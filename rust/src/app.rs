//! Main egui application — ThoughtSlayerApp.
//!
//! Owns all core components, drains the sniffer channel each frame,
//! and renders the full CRT-styled UI.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver};
use std::time::{SystemTime, UNIX_EPOCH};

use eframe::egui;

use crate::core::behavior::BehaviorAnalyzer;
use crate::core::connection_log::ConnectionLog;
use crate::core::correlation::CorrelationEngine;
use crate::core::ioc::IocStore;
use crate::core::lan::LanMonitor;
use crate::core::playbook::{ActionKind, PlannedAction, PlaybookEngine};
use crate::core::deception::DeceptionEngine;
use crate::core::dns::DnsResolver;
use crate::core::dns_exfil::{DgaDetector, DnsExfilDetector};
use crate::core::dns_provenance::{DnsProvenance, EgressCandidate, FindingKind, Provenance};
use crate::core::etw::{EtwMonitor, EtwEvent, FileMonitor};
use crate::core::exfil::{ExfilDetector, ExfilFinding, FlowContext};
use crate::core::file_intel::FileIntelWorker;
use crate::core::signer_ledger::{LedgerVerdict, SignerLedger};
use crate::core::identity::{self, IdentityLedger, IdentityVerdict};
use crate::core::evidence::{self, DnsFact, DownloadFact, EvidenceInput, Factor, Habit};
use crate::core::provenance::{self, DownloadCase, Motw};
use crate::core::tracker::{CONTESTED_PREFIX, FRIEND_PROCESS_REASON};
use crate::core::netpath::{NetPathFinding, NetPathJudge, NetPathWatcher, NetPathWhat};
use crate::core::containment::{Freezer, DEFAULT_FREEZE_MINUTES};
use crate::core::webservice::{Looker, WebServiceFinding, WebServiceWatch};
use crate::core::loopback::{LoopbackSentinel, Side};
use crate::core::firsts::{FirstKind, FirstsLog};
use crate::core::intent::Intent;
use crate::core::tracker::LOLBIN_PENDING_PREFIX;
use crate::core::tuning::Tuning;
use crate::core::remote_control as rc;
use crate::core::firewall::{FirewallWorker, FwOp, FwOrigin};
use crate::core::firewall::FirewallManager;
use crate::core::driver_service::{self, LoadOutcome};
use crate::core::ioctl::KernelMode;
use crate::core::kernel_link::{decide_verdict, KernelLink, VerdictInput};
use crate::core::geo::GeoLocator;
use crate::core::honeypot::HoneypotDetector;
use crate::core::lateral_movement::LateralMovementDetector;
use crate::core::models::{Classification, ConnectionKey, ConnectionRecord};
use crate::core::process_policy::ProcessPolicyEngine;
use crate::core::process_resolver::ProcessResolver;
use crate::core::rule_engine::RuleEngine;
use crate::core::port_baseline::PortBaselineDetector;
use crate::core::scan_detector::ScanDetector;
use crate::core::signal::{SecuritySignal, SignalKind, SignalLog};
use crate::core::sniffer::Sniffer;
use crate::core::threat_intel::ThreatIntel;
use crate::core::tracker::ConnectionTracker;

use crate::core::action_center::{self as ac, Action, AlertInput, Case, DeviceInput, Dismissals, History, SystemState, UndoOp};
use crate::core::field_guide::{self, Place};
use crate::ui::alerts::{AlertAction, AlertPanel, AlertTag};
use crate::ui::action_center::{AcContext, AcRequest, ActionCenterView};
use crate::ui::field_guide::{FieldGuideView, GuideOutput};
use crate::ui::connection_table::{ConnectionTable, FilterMode, TableAction};
use crate::ui::crt::{BootAnimation, BootStats, PhosphorTitleBar, SignalMeter, paint_scanlines, paint_hazard_border};
use crate::ui::world_map;
use crate::ui::graph::{GraphLayout, HOME_ID, MAX_NODES};
use crate::ui::theme;
use crate::utils::sound;

// ── Toast helpers ──────────────────────────────────────────────────

/// Scan `msg` for the first IPv4 address and return it.
fn extract_ipv4_from_msg(msg: &str) -> Option<String> {
    // Walk the message splitting on whitespace and common delimiters,
    // then try to parse each token as a dotted-quad IPv4 address.
    for word in msg.split(|c: char| c.is_whitespace() || c == '(' || c == ')' || c == '[' || c == ']') {
        // Strip trailing port if present (e.g. "1.2.3.4:443")
        let w = word.split(':').next().unwrap_or(word);
        let parts: Vec<&str> = w.split('.').collect();
        if parts.len() == 4
            && parts.iter().all(|p| {
                !p.is_empty()
                    && p.len() <= 3
                    && p.chars().all(|c| c.is_ascii_digit())
                    && p.parse::<u8>().is_ok()
            })
        {
            return Some(w.to_owned());
        }
    }
    None
}

/// Scan `msg` for the first `*.exe` token and return it (lower-case).
fn extract_exe_from_msg(msg: &str) -> Option<String> {
    msg.split_whitespace()
        .find(|t| t.to_lowercase().ends_with(".exe"))
        .map(|t| t.trim_matches(|c: char| !c.is_alphanumeric() && c != '.' && c != '_' && c != '-').to_lowercase())
}

/// True if the current process is running with Administrator rights.
///
/// ThoughtSlayer needs elevation for firewall writes, TCP kill, and full
/// process resolution of system-owned PIDs; when unelevated those actions
/// silently fail, so the UI surfaces a warning banner.  The embedded manifest
/// (see `build.rs`) normally forces elevation at launch, making this a
/// defense-in-depth fallback for builds/launchers where the manifest is absent.
/// On non-Windows builds this returns true (the gated actions are Windows-only).
#[cfg(target_os = "windows")]
fn process_is_elevated() -> bool {
    // IsUserAnAdmin (shell32) is the simplest reliable elevation probe and is
    // present on every supported Windows version.
    extern "system" {
        fn IsUserAnAdmin() -> i32; // BOOL
    }
    unsafe { IsUserAnAdmin() != 0 }
}

#[cfg(not(target_os = "windows"))]
fn process_is_elevated() -> bool {
    true
}

/// Terminate a process by PID (the SOAR `KillProcess` action). Returns true on
/// success. This function performs NO safety checks — the caller MUST gate it
/// behind elevation and `is_protected_process`.
#[cfg(target_os = "windows")]
fn kill_process(pid: u32) -> bool {
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn TerminateProcess(handle: isize, exit_code: u32) -> i32;
        fn CloseHandle(handle: isize) -> i32;
    }
    const PROCESS_TERMINATE: u32 = 0x0001;
    if pid == 0 {
        return false;
    }
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h == 0 {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

#[cfg(not(target_os = "windows"))]
fn kill_process(_pid: u32) -> bool {
    false
}

/// Processes the SOAR engine must NEVER terminate — killing these can bluescreen
/// or destabilise Windows. An empty/unknown name is also treated as protected
/// (fail safe). Matched case-insensitively on the bare process name.
fn is_protected_process(name: &str) -> bool {
    // One list for SOAR and the Action Center.
    crate::core::action_center::is_protected_process(name)
}

// ── Bottom tab selection ───────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BottomTab {
    Alerts,
    Incidents,
    Log,
    Map,
    Graph,
    Timeline,
    Devices,
    /// Zero-Trust policy workbench.
    Policy,
    /// Open ports and how far they reach (INTELLIGENCE_BATCH2 G1).
    Exposure,
}

fn bottom_tab_label(t: BottomTab) -> &'static str {
    match t {
        BottomTab::Alerts => "ALERTS", BottomTab::Incidents => "INCIDENTS", BottomTab::Log => "LOG",
        BottomTab::Map => "MAP", BottomTab::Graph => "GRAPH", BottomTab::Timeline => "TIMELINE",
        BottomTab::Devices => "DEVICES", BottomTab::Policy => "POLICY",
        BottomTab::Exposure => "EXPOSURE",
    }
}

/// Open File Explorer with `path` selected (local only). Refuses paths with
/// quotes (they'd break the argument) and reports a missing file honestly.
/// Titles of `pid`'s visible top-level windows (for "unsaved work is lost").
#[cfg(windows)]
fn window_titles(pid: u32) -> Vec<String> {
    #[link(name = "user32")]
    extern "system" {
        fn EnumWindows(cb: extern "system" fn(isize, isize) -> i32, lparam: isize) -> i32;
        fn GetWindowThreadProcessId(hwnd: isize, pid: *mut u32) -> u32;
        fn IsWindowVisible(hwnd: isize) -> i32;
        fn GetWindowTextW(hwnd: isize, buf: *mut u16, max: i32) -> i32;
    }
    struct Ctx { pid: u32, out: Vec<String> }
    extern "system" fn cb(hwnd: isize, lparam: isize) -> i32 {
        // SAFETY: lparam is the &mut Ctx passed below, alive for the call.
        let ctx = unsafe { &mut *(lparam as *mut Ctx) };
        let mut owner = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut owner); }
        if owner == ctx.pid && unsafe { IsWindowVisible(hwnd) } != 0 {
            let mut buf = [0u16; 256];
            let n = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if n > 0 {
                let t = String::from_utf16_lossy(&buf[..n as usize]).trim().to_string();
                if !t.is_empty() && ctx.out.len() < 16 { ctx.out.push(t); }
            }
        }
        1
    }
    let mut ctx = Ctx { pid, out: Vec::new() };
    unsafe { EnumWindows(cb, &mut ctx as *mut Ctx as isize); }
    ctx.out
}

#[cfg(not(windows))]
fn window_titles(_pid: u32) -> Vec<String> { Vec::new() }

/// Relaunch this executable with the "runas" verb (UAC prompt). Ok = the new
/// elevated copy is starting; Err = a plain reason (declined, failed).
#[cfg(windows)]
fn relaunch_as_admin() -> Result<(), String> {
    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(hwnd: isize, op: *const u16, file: *const u16, params: *const u16,
                         dir: *const u16, show: i32) -> isize;
    }
    let exe = std::env::current_exe().map_err(|e| format!("couldn't find this program's file ({e})"))?;
    let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let wide = |s: &std::ffi::OsStr| -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(std::iter::once(0)).collect()
    };
    let op: Vec<u16> = "runas".encode_utf16().chain(std::iter::once(0)).collect();
    let file = wide(exe.as_os_str());
    let d = wide(dir.as_os_str());
    // Keep the preview harness's screen selection, if any (env is inherited).
    let r = unsafe { ShellExecuteW(0, op.as_ptr(), file.as_ptr(), std::ptr::null(), d.as_ptr(), 1) };
    match r {
        x if x > 32 => Ok(()),
        5 => Err("stayed as is \u{2014} the Administrator prompt was declined".into()),
        x => Err(format!("couldn't restart as Administrator (code {x})")),
    }
}

#[cfg(not(windows))]
fn relaunch_as_admin() -> Result<(), String> { Err("needs Windows".into()) }

fn show_in_explorer(path: &str) -> (String, bool) {
    let p = std::path::Path::new(path);
    if path.contains('"') || !p.is_absolute() {
        return ("That path can't be opened".into(), false);
    }
    if !p.exists() {
        return (format!("The file is gone: {}", path), false);
    }
    let mut cmd = crate::utils::proc::quiet_command("explorer.exe");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.raw_arg(format!("/select,\"{}\"", path));
    }
    match cmd.spawn() {
        Ok(_) => ("Opened in File Explorer".into(), true),
        Err(e) => (format!("Couldn't open File Explorer: {}", e), false),
    }
}

/// What the Action Center's cases were built from: records, alerts, signals,
/// incidents, LAN devices, elevation, ETW.
/// Action Center cache key: the state the cases are built from. The last
/// field is the frozen-programs state (count + the current minute while any
/// is frozen, so "auto-thaw in N min" stays true).
type AcKey = (u64, u64, usize, u64, usize, usize, bool, bool, (usize, u64));

/// Hover text for a Field Guide entry ("" if the id is unknown).
fn guide_tip(id: &str) -> String {
    field_guide::get(id).map(crate::ui::field_guide::hover_text).unwrap_or_default()
}

/// The OS timezone's *standard* (non-DST) UTC offset in minutes, where
/// `UTC = local + bias`. Used only to estimate a rough HOME longitude when no
/// `home_location.json` exists. Returns None if the timezone is unknown.
#[cfg(windows)]
fn os_standard_bias_minutes() -> Option<i32> {
    // SYSTEMTIME is 8 × WORD; only the overall struct size/layout matters here.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SystemTime { _data: [u16; 8] }
    #[repr(C)]
    struct TimeZoneInformation {
        bias:          i32,
        standard_name: [u16; 32],
        standard_date: SystemTime,
        standard_bias: i32,
        daylight_name: [u16; 32],
        daylight_date: SystemTime,
        daylight_bias: i32,
    }
    extern "system" {
        fn GetTimeZoneInformation(info: *mut TimeZoneInformation) -> u32;
    }
    const TIME_ZONE_ID_INVALID: u32 = 0xFFFF_FFFF;
    unsafe {
        let mut tzi: TimeZoneInformation = std::mem::zeroed();
        if GetTimeZoneInformation(&mut tzi) == TIME_ZONE_ID_INVALID {
            return None;
        }
        // The standard (non-DST) offset reflects the zone's geographic meridian.
        Some(tzi.bias + tzi.standard_bias)
    }
}

// ── Bottom tab selection ───────────────────────────────────────────

/// Top-level main-window view: the live connection monitor (table + the
/// bottom-tabs panel), the full-window DASHBOARD hub, or the full-window MAP
/// (the same geo map as the MAP bottom tab, given the whole central area).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MainView {
    Monitor,
    Dashboard,
    Map,
    /// Field Guide page (plain-language explanations).
    Guide,
    /// Action Center page (what needs you; manual actions + history).
    Actions,
}

impl MainView {
    fn label(self) -> &'static str {
        match self {
            MainView::Monitor => "MONITOR", MainView::Dashboard => "DASHBOARD",
            MainView::Map => "MAP", MainView::Guide => "GUIDE", MainView::Actions => "ACTIONS",
        }
    }
}

// ── In-app toast notification ──────────────────────────────────────

struct ToastEntry {
    id:         u64,
    message:    String,
    color:      egui::Color32,
    created_at: f64,
    /// IPv4 address extracted from the message (for context menu).
    ip:         Option<String>,
    /// Process name extracted from the message (for context menu).
    proc_name:  Option<String>,
}

impl ToastEntry {
    fn new(id: u64, msg: impl Into<String>, color: egui::Color32, now: f64) -> Self {
        let message: String = msg.into();
        let ip        = extract_ipv4_from_msg(&message);
        let proc_name = extract_exe_from_msg(&message);
        Self { id, message, color, created_at: now, ip, proc_name }
    }

    fn alpha(&self, now: f64) -> f32 {
        const LIFETIME: f64 = 5.0;
        const FADE_START: f64 = 3.5;
        let age = now - self.created_at;
        if age >= LIFETIME { return 0.0; }
        if age >= FADE_START {
            1.0 - ((age - FADE_START) / (LIFETIME - FADE_START)) as f32
        } else {
            1.0
        }
    }

    fn is_expired(&self, now: f64) -> bool {
        (now - self.created_at) >= 5.0
    }
}

/// Context-menu state for a right-clicked map marker: every connection behind
/// it (a marker merges all connections to one IP, and nearby IPs cluster into
/// one marker), which row the actions apply to, and the screen anchor to draw
/// the popup at. `map_menu` is `Some` while the menu is open.
#[derive(Debug, Clone)]
struct MapMenuState {
    /// Snapshot taken when the menu opened, so rows don't reshuffle under the pointer.
    entries:   Vec<MapMenuEntry>,
    /// Connections before the display cap.
    total:     usize,
    /// Distinct endpoints (IPs) in the marker.
    endpoints: usize,
    selected:  usize,
    pos:       egui::Pos2,
}

/// One connection listed in a map marker's right-click menu.
#[derive(Debug, Clone)]
struct MapMenuEntry {
    ip:      String,
    /// Remote port; 0 for an endpoint known only from the recent log.
    port:    u16,
    process: String,
    pid:     u32,
    state:   String,
    /// First seen (UNIX s); 0 when unknown.
    since:   f64,
    cls:     Classification,
    live:    bool,
    org:     String,
    country: String,
}

/// Most connections a marker's menu lists (the rest: zoom in to split it).
const MAP_MENU_CAP: usize = 500;

/// Every connection behind a map marker: each TCP record to each member IP,
/// or — for an endpoint only in the recent log — one row for it. Ordered most
/// important first (live, then FOE > UNKNOWN > FRIEND, then IP, process,
/// port) and capped at `cap`; also returns the uncapped count.
fn map_menu_entries(nodes: &[&MapNode], records: &[ConnectionRecord], cap: usize) -> (Vec<MapMenuEntry>, usize) {
    let mut by_ip: HashMap<&str, Vec<&ConnectionRecord>> = HashMap::new();
    for r in records {
        if r.key.protocol != "UDP" && !r.key.remote_addr.is_empty() {
            by_ip.entry(r.key.remote_addr.as_str()).or_default().push(r);
        }
    }
    let mut out = Vec::new();
    for nd in nodes {
        match by_ip.get(nd.ip.as_str()) {
            Some(recs) => for r in recs {
                out.push(MapMenuEntry {
                    ip: nd.ip.clone(), port: r.key.remote_port, process: r.process_name.clone(), pid: r.pid,
                    state: r.state.clone(), since: r.first_seen, cls: r.classification,
                    live: !matches!(r.state.as_str(), "CLOSED" | "TIME_WAIT"),
                    org: nd.org.clone(), country: nd.country.clone(),
                });
            },
            None => out.push(MapMenuEntry {
                ip: nd.ip.clone(), port: 0, process: nd.process.clone(), pid: 0,
                state: "recent".to_string(), since: 0.0, cls: nd.cls, live: false,
                org: nd.org.clone(), country: nd.country.clone(),
            }),
        }
    }
    out.sort_by(|a, b| b.live.cmp(&a.live)
        .then(map_cls_rank(b.cls).cmp(&map_cls_rank(a.cls)))
        .then(a.ip.cmp(&b.ip))
        .then(a.process.cmp(&b.process))
        .then(a.port.cmp(&b.port)));
    let total = out.len();
    out.truncate(cap);
    (out, total)
}

/// One fixed-width line for a map menu row: state dot, address, process
/// (pid), short TCP state, age.
fn map_menu_row_text(e: &MapMenuEntry, now: f64) -> String {
    let addr = match (e.port, e.ip.contains(':')) {
        (0, _)     => e.ip.clone(),
        (p, true)  => format!("[{}]:{}", e.ip, p),
        (p, false) => format!("{}:{}", e.ip, p),
    };
    let proc_: String = if e.process.is_empty() { "<unknown>".to_string() } else { e.process.chars().take(16).collect() };
    let who = if e.pid > 0 { format!("{} ({})", proc_, e.pid) } else { proc_ };
    let state = match e.state.as_str() {
        "ESTABLISHED" => "EST".to_string(),
        "TIME_WAIT"   => "T-WAIT".to_string(),
        "CLOSE_WAIT"  => "C-WAIT".to_string(),
        "SYN_SENT"    => "SYN".to_string(),
        s => s.to_ascii_lowercase().chars().take(7).collect(),
    };
    let age = if e.since > 0.0 { crate::utils::net::format_duration((now - e.since).max(0.0)) } else { String::new() };
    format!("{} {:<22} {:<24} {:<7} {}", if e.live { "\u{25CF}" } else { "\u{25CB}" }, addr, who, state, age)
}

/// A LOLBin connection waiting for its lookup (see `judge_lolbin_pending`).
struct LolbinPending {
    key:        ConnectionKey,
    pid:        u32,
    name:       String,
    first_seen: f64,
}

/// P1: which remote-control tool a PID is (cached; `settled` once its
/// signature verdict was known, so a renamed copy is matched by publisher).
struct RemotePid {
    tool:    Option<&'static str>,
    name:    String,
    path:    String,
    settled: bool,
    at:      f64,
}

/// P1: one remote-control session, from its first live second until it has
/// been quiet for `rc::SESSION_IDLE_END_SECS`.
struct RemoteEpisode {
    started:   f64,
    last_live: f64,
    evidence:  rc::Evidence,
    /// The gate has decided (loud or quiet) — once per session.
    judged:    bool,
    /// Waiting for the tool's signature verdict since (UNIX).
    waiting:   Option<f64>,
}

/// P1: the hazard banner under the title bar (one per tool).
struct RemoteBanner {
    tool:      &'static str,
    label:     &'static str,
    /// Program name as the tuning rule scopes it ("anydesk.exe").
    name:      String,
    path:      String,
    publisher: String,
    evidence:  rc::Evidence,
    live:      bool,
    /// When the session began (UNIX).
    since:     f64,
    /// When it appeared (UNIX) — "I started this" arms after `REMOTE_ARM_SECS`.
    shown_at:  f64,
    /// Why it asked, in plain words.
    reason:    String,
    /// The outcome of END IT.
    note:      Option<(String, bool)>,
}

/// P3: a clipboard swap waiting for you (a banner under the title bar).
struct ClipBanner {
    kind:       &'static str,
    from:       Option<String>,
    to:         String,
    /// The address you meant — memory only, dropped after `RESTORE_SECS`.
    original:   Option<String>,
    writer_pid: u32,
    name:       String,
    path:       String,
    publisher:  String,
    shown_at:   f64,
    note:       Option<(String, bool)>,
}

/// P5: a new startup entry waiting to be judged (signatures, a connection).
struct PersistPending {
    entry:    crate::core::persistence::Entry,
    target:   crate::core::persistence::Target,
    appeared: f64,
}

/// P4: is the process at `path` the program this capture entry names?
fn capture_matches(u: &crate::core::capture_watch::InUse, path: &str) -> bool {
    if u.packaged {
        let fam = u.app.split('_').next().unwrap_or(&u.app).to_ascii_lowercase();
        path.to_ascii_lowercase().contains(&format!("\\windowsapps\\{}_", fam))
    } else {
        path.eq_ignore_ascii_case(&u.app)
    }
}

/// "I started this" can't be clicked for this long after the banner appears,
/// so the question is on screen before anyone can answer it.
const REMOTE_ARM_SECS: f64 = 4.0;

/// The UI's idle frame rate: one frame a second keeps clocks, countdowns and
/// timers true. Everything that moves requests its own frames while it moves;
/// workers wake the UI when they have news (`utils::wake`).
const HEARTBEAT: std::time::Duration = std::time::Duration::from_millis(1000);

/// A verdict in full words for reports (the LOG abbreviates UNKNOWN).
fn verdict_word(c: Classification, routine: bool) -> &'static str {
    match c {
        Classification::Friend => "FRIEND",
        Classification::Foe => "FOE",
        Classification::Unknown if routine => "ROUTINE",
        Classification::Unknown => "UNKNOWN",
    }
}

/// One open port on this machine, as EXPOSURE lists it.
struct ExposureDoor {
    reach: crate::core::exposure::Reach,
    tcp:   bool,
    port:  u16,
    /// Bound addresses folded into this row (e.g. 0.0.0.0 and ::).
    addrs: Vec<String>,
    pid:   u32,
    name:  String,
    path:  String,
    info:  Option<crate::core::exposure::PortInfo>,
    /// One of ThoughtSlayer's own DECEPTION tripwires: nothing real listens
    /// there, so it is never counted as remote access nor offered a "close".
    decoy: bool,
}

/// Sidecar session metadata persisted next to the connection log
/// (`thoughtslayer_state.meta.json`): cumulative counters + last map view.
#[derive(serde::Serialize, serde::Deserialize)]
struct SessionMeta {
    total_seen:    u64,
    proc_timeline: HashMap<String, (f64, f64)>,
    map_zoom:      Option<f32>,
    /// Legacy pixel pan (pre-2026-09 map) — no longer read: a pixel offset is
    /// meaningless once the panel is a different size. Kept for file compat.
    #[serde(default)]
    map_pan_x:     Option<f32>,
    #[serde(default)]
    map_pan_y:     Option<f32>,
    /// Map view center in degrees (lon, lat).
    #[serde(default)]
    map_center_lon: Option<f32>,
    #[serde(default)]
    map_center_lat: Option<f32>,
    /// MONITOR grouped by program (None = never chosen → grouped).
    #[serde(default)]
    monitor_grouping: Option<bool>,
    /// The user's own fold choices per program group (true = folded).
    #[serde(default)]
    monitor_folds: HashMap<String, bool>,
}

// ── Application ────────────────────────────────────────────────────

pub struct ThoughtSlayerApp {
    // Core engines
    sniffer:     Sniffer,
    tracker:     ConnectionTracker,
    geo:         GeoLocator,
    resolver:    ProcessResolver,
    firewall:    FirewallManager,
    conn_log:    ConnectionLog,

    // Live connection records + index (remote key → position in `records`)
    records:     Vec<ConnectionRecord>,
    record_map:  HashMap<ConnectionKey, usize>,

    // UI widgets
    title_bar:   PhosphorTitleBar,
    table:       ConnectionTable,
    alerts:      AlertPanel,
    boot:        BootAnimation,
    signal:      SignalMeter,
    bottom_tab:  BottomTab,
    view:        MainView,

    // System tray (Windows only)
    #[cfg(target_os = "windows")]
    tray_icon:    Option<tray_icon::TrayIcon>,
    #[cfg(target_os = "windows")]
    tray_quit_id: Option<tray_icon::menu::MenuId>,
    #[cfg(target_os = "windows")]
    tray_show_id: Option<tray_icon::menu::MenuId>,
    window_hidden:  bool, // true while minimized-to-tray (window hidden)
    quitting:       bool, // true once a real quit is confirmed / in progress
    shutdown_saved: bool, // guards shutdown_save() so it runs at most once
    is_elevated:    bool, // running as Administrator (firewall/kick enabled)

    // Toast notifications (transient corner popups)
    toasts:      Vec<ToastEntry>,

    // Sparkline data — process_name → 10s activity buckets (last 12 = 2 min window)
    conn_history:        HashMap<String, VecDeque<u32>>,
    conn_tick_counts:    HashMap<String, u32>,
    last_sparkline_tick: f64,

    // Blocklist update channel (populated when background download is running)
    blocklist_rx:        Option<Receiver<BlocklistMsg>>,

    // Currently-inspected IP (drives the floating inspect window)
    inspect_target:      Option<(String, String)>, // (ip, process_name)
    /// Screen point the inspect window should open next to (the clicked map
    /// cluster / graph node / pointer). Consumed on the frame it is placed.
    inspect_anchor:      Option<egui::Pos2>,
    /// Set by `open_inspect`: place the window at the anchor on the next frame
    /// (afterwards it stays wherever the user drags it).
    inspect_reposition:  bool,
    map_menu:            Option<MapMenuState>,
    /// GUIDE page state (search, selection).
    guide:               FieldGuideView,
    /// Where the GUIDE's BACK button returns to (set when the guide opens).
    guide_return:        Option<(MainView, BottomTab)>,
    /// ACTIONS page state, its persisted action history, this session's
    /// "reviewed" dismissals, and the cases last built (with the state key
    /// they were built from — rebuilt only when that state changes).
    action_view:         ActionCenterView,
    action_history:      History,
    dismissals:          Dismissals,
    ac_cache:            Option<(AcKey, std::rc::Rc<Vec<Case>>)>,
    /// Visual-preview hook (`TS_PREVIEW_VIEW=map:menu`): open the busiest
    /// marker's menu on the first map frame — the harness can't right-click.
    preview_map_menu:    bool,
    /// Visual-preview hook (`map:…:pick`): open the map's PROGRAM picker (U7).
    preview_map_pick:    bool,
    /// Visual-preview hook (`…:case`): write a case file for the busiest
    /// named program once connections exist.
    preview_case:        bool,
    /// Visual-preview hook (`…:remote-started`): answer the sample P1 banner
    /// "I started this" once it arms (the harness can't click).
    preview_remote_started: bool,
    /// Visual-preview hook (`actions:check`): run IS MY COMPUTER OK? once
    /// connections have settled.
    preview_check: bool,
    /// Visual-preview hook (`actions:rdns-off`): press TURN LOOKUPS OFF after
    /// 12 s, through the normal action path (the preview's own data copy).
    preview_rdns_off: bool,
    /// Visual-preview hook (`actions:freeze`): a harmless `ping` child of the
    /// harness, frozen through the normal action path (pid, frozen yet).
    preview_freeze: Option<(u32, bool)>,

    // Port-scan / sweep detection
    scan_detector:       ScanDetector,

    // Map pan/zoom state
    map_zoom:             f32,
    /// Map view center as (x = lon, y = lat) degrees; zoom 1.0 = world covers the view.
    map_center:           egui::Vec2,
    /// Map layer toggles + the cached endpoint snapshot (rebuilt ≤ 2×/s).
    map_show_arcs:        bool,
    map_show_mesh:        bool,
    map_show_recent:      bool,
    /// EXPOSURE layer (U5): open doors as notches on HOME + inbound arcs.
    map_show_exposure:    bool,
    /// 24-hour ghost trails (U6) and their cached texture.
    map_show_trails:      bool,
    map_trails:           crate::ui::ghost_trails::GhostLayer,
    /// Program focus (U7): the map shows this program only. Not persisted.
    map_focus:            Option<String>,
    /// The focused program's bytes/s per address (U7).
    map_focus_rates:      crate::utils::rate::RateWindow<String>,
    map_nodes:            Vec<MapNode>,
    map_nodes_at:         f64,
    /// Bytes/s per address over steady 2 s windows (ETW delivers bytes in
    /// ~1 s bursts; a 0.5 s sample would blink between 0 and double).
    map_rates:            crate::utils::rate::RateWindow<String>,
    home_lat:             f32,
    home_lon:             f32,
    map_needs_home_center: bool, // true until first render auto-centers on HOME

    // World map texture (Natural Earth data, loaded lazily)
    world_map:   world_map::WorldMap,

    // Connection graph tab — force-directed process→IP topology.
    graph:                GraphLayout,
    graph_group_country:  bool,          // add a country tier (IP→country clustering)
    graph_drag:           Option<String>, // node id currently being dragged
    graph_focus:          Option<String>, // node spotlighted by click (focus mode)
    graph_color_heat:     bool,          // HEAT color mode: IP nodes ramped by degree
    graph_seen:           HashMap<String, f64>, // first-seen wall-clock per node (spawn-in)
    /// G8: bytes/s per graph edge and per node (`graph_edge_key`), over
    /// steady 2 s windows, measured only while the GRAPH is on screen.
    graph_rates:          crate::utils::rate::RateWindow<u64>,

    // Monotonic ID counter for toast Areas
    toast_next_id: u64,

    // State
    data_dir:          PathBuf,
    total_seen:        u64,
    frame_count:       u64,
    last_state_save:   f64,
    last_session_save: f64,
    session_start:     f64,

    // Connection rate (rolling 10-second window, new-connection timestamps)
    conn_rate_window: VecDeque<f64>,
    // Per-second history of the connection rate for the dashboard sparkline
    // (capped ring; ~2 minutes of trend). Sampled in `update`.
    rate_history:     VecDeque<f32>,
    last_rate_sample: f64,

    // Process timeline: name → (first_seen, last_seen) this session
    proc_timeline:   HashMap<String, (f64, f64)>,

    // Pending confirmation for destructive CLEAR action
    confirm_clear:   bool,

    // Height of the resizable bottom-tabs panel — self-managed for deterministic
    // behaviour across ALL tabs (egui's built-in panel resize did not persist here).
    bottom_panel_h:  f32,
    /// LOG tab's own filter box (independent of the connection-table search).
    log_search:      String,
    /// DASHBOARD layout feedback: last frame's natural height of the KPI,
    /// insight and composition rows, and of the whole page minus stretch.
    dash_row_nat:    [f32; 3],
    dash_nat_total:  f32,
    /// Wall-clock (egui time) cadence timers — replace frame-count modulo
    /// timers, whose period depended on the (now adaptive) frame rate.
    last_tray_tip:       f64,
    /// Bumped whenever `records` change in a way the GRAPH model reflects.
    records_gen:         u64,
    graph_model:         Option<std::rc::Rc<GraphModel>>,
    last_signal_decay:   f64,
    last_resolver_prune: f64,

    // Detection / analysis engines
    lateral_detector:    LateralMovementDetector, // cross-IP private subnet sweep
    rule_engine:         RuleEngine,              // temporal + statistical rules
    port_baseline:       PortBaselineDetector,    // per-process remote-port baseline
    behavior:            BehaviorAnalyzer,        // UEBA behavioural baseline + anomaly
    deception:           DeceptionEngine,         // opt-in honeyport tripwires

    // Structured security-signal bus — typed detections for correlation / response.
    signals:             SignalLog,
    correlation:         CorrelationEngine,       // ranked ATT&CK incident chains
    playbook:            PlaybookEngine,          // SOAR-lite response playbooks

    // Offline IOC store — binary-hash / domain / ASN reputation from data/iocs/
    ioc:                 IocStore,
    // Permanent-by-path SHA-256 cache for process binaries (IOC hashing)
    exe_hash_cache:      HashMap<String, Option<String>>,
    /// Background netsh runner (block/unblock never runs on the UI thread).
    fw_worker:           FirewallWorker,
    /// IPs this session has confirmed blocked (→ unix time of confirmation) —
    /// lets repeat AUTO-blocks for the same peer skip netsh. Reconciled against
    /// every rule listing taken after that time, so a rule deleted outside the
    /// app (Defender UI, `netsh advfirewall reset`) re-enables auto-blocking.
    fw_blocked:          HashMap<String, f64>,
    /// When the in-flight rule listing was started (for that reconciliation).
    blocked_rules_started: f64,
    /// A forced refresh was requested while one was already running.
    blocked_rules_again:   bool,
    /// "Remove ALL ThoughtSlayer firewall rules" awaiting confirmation.
    fw_clear_all_confirm:  bool,
    /// Process whose switch to Zero-Trust ENFORCE awaits confirmation.
    zt_confirm:            Option<String>,
    /// Background signature + SHA-256 verification of first-seen binaries.
    file_intel:          FileIntelWorker,
    /// Connections awaiting their binary's verdict, by executable path.
    sig_waiters:         HashMap<String, Vec<SigWaiter>>,
    /// Per-path file fingerprint (size, mtime) at verification + when it was
    /// last re-checked — a changed file invalidates the cached signature.
    sign_meta:           HashMap<String, ((u64, u64), f64)>,
    /// Signer continuity ledger (DETECTION_BATCH1 #2): hash + publisher per
    /// executable path across sessions; flags a binary swapped at a known path.
    ledger:              SignerLedger,
    /// Signed → unsigned swaps waiting for a second verification (catalog
    /// verification can fail briefly while Windows is servicing files).
    swap_confirm:        HashMap<String, PendingSwap>,
    /// Program identities (name + publisher + folder class) across sessions:
    /// impostor detection and identity-checked trust (INTELLIGENCE_BATCH2 C3).
    identity:            IdentityLedger,
    /// Mark-of-the-Web + creation time per executable path, from the
    /// file-intel worker (INTELLIGENCE_BATCH2 D1). `None` mark = not downloaded.
    motw_cache:          HashMap<String, (Option<Motw>, Option<f64>)>,
    /// Paths whose first public connection has been judged for FRESH-DOWNLOAD.
    download_checked:    std::collections::HashSet<String>,
    /// Detections this session by pid / program: (tag, unix time). A program
    /// named in one is not ROUTINE for `FLAG_SECS` (INTELLIGENCE_BATCH2 C1/C2).
    flagged_pids:        HashMap<u32, (&'static str, f64)>,
    flagged_names:       HashMap<String, (&'static str, f64)>,
    /// Last time unsettled evidence was re-assessed (unix).
    last_evidence_tick:  f64,
    /// Roads-out integrity (INTELLIGENCE_BATCH2 D2): a change-notification
    /// watcher thread + the judge that learns hosts / proxy / DNS / gateway.
    netpath_watch:       NetPathWatcher,
    netpath:             NetPathJudge,
    /// FREEZE / THAW (INTELLIGENCE_BATCH2 A1): suspended + jailed programs.
    freezer:             Freezer,
    /// Web-service abuse (INTELLIGENCE_BATCH2 D5): non-owner programs
    /// resolving Telegram bots / webhooks / paste sites / tunnels.
    webservice:          WebServiceWatch,
    /// Loopback sentinel (INTELLIGENCE_BATCH2 D4): programs on a browser's
    /// remote-debugging port.
    loopback_watch:      LoopbackSentinel,
    /// NEW TODAY (INTELLIGENCE_BATCH2 G3): what changed today.
    firsts:              FirstsLog,
    /// Tuning rules from feedback (INTELLIGENCE_BATCH2 A6).
    tuning:              Tuning,
    /// Which Windows services run in which PID (names the svchost rows).
    services:            crate::core::services::ServiceWatcher,
    /// DLL sideload checks of signed programs in user folders (D6).
    sideload:            crate::core::sideload::SideloadWorker,
    /// LOLBins that reached Microsoft's cloud before their lookup was seen:
    /// judged once the name arrives or the settle time passes.
    lolbin_pending:      Vec<LolbinPending>,
    /// Tech-support scam guard (P1): per-tool upload meter, session history,
    /// the PID → tool cache, direct connections into a tool, open sessions
    /// and the hazard banner.
    remote_meter:        rc::SessionMeter,
    remote_sessions:     rc::RemoteSessions,
    remote_pids:         HashMap<u32, RemotePid>,
    remote_direct:       HashMap<&'static str, (String, u32, f64)>,
    remote_episodes:     HashMap<&'static str, RemoteEpisode>,
    remote_banners:      Vec<RemoteBanner>,
    remote_scan_gen:     u64,
    last_remote_tick:    f64,
    /// TCP ports something is waiting on (sniffer snapshot, EXPOSURE).
    listeners:           Vec<crate::core::models::Listener>,
    /// Their programs (pid → name, path), resolved when the set changes.
    listener_procs:      HashMap<u32, (String, String)>,
    /// EXPOSURE rows, rebuilt when connections or listeners change.
    exposure_cache:      Option<(u64, std::rc::Rc<Vec<ExposureDoor>>, usize)>,
    /// EXPOSURE also lists doors only this PC can reach.
    exposure_show_local: bool,
    /// EXPOSURE fixes: the close / reopen waiting for YES, the last result
    /// (text, ok, UNIX time), and Windows Firewall's state (read off-thread,
    /// ≤ once a minute while EXPOSURE is on screen).
    door_confirm:        Option<Action>,
    door_note:           Option<(String, bool, f64)>,
    fw_state:            crate::core::door_fix::FwState,
    fw_state_at:         f64,
    fw_state_rx:         Option<std::sync::mpsc::Receiver<crate::core::door_fix::FwState>>,
    /// Quit was requested while programs are frozen: ask what to do first.
    quit_prompt:         bool,
    /// The user answered the frozen-programs quit prompt.
    quit_confirmed:      bool,
    /// Why RESTART AS ADMINISTRATOR didn't happen (declined prompt, error).
    elevate_note:        Option<String>,
    /// Blast radius of the action awaiting confirmation: (action label, lines).
    impact_cache:        Option<(String, Vec<String>)>,
    /// The Action Center asked for RESTART AS ADMINISTRATOR.
    pending_elevate:     bool,

    // LAN asset inventory — passive ARP/NDP neighbor discovery + rogue-device alerting
    lan:                 LanMonitor,

    // ETW kernel network telemetry — per-flow byte counts + forward DNS queries
    etw:                 EtwMonitor,
    // Byte deltas for a ConnectionKey the poller hasn't created a record for
    // yet (ETW events can arrive before the next 500ms poll tick creates it).
    etw_pending_bytes:   HashMap<ConnectionKey, (u64, u64)>,
    // Kernel-File sensor (INTELLIGENCE_BATCH3 P2/P7): its own ETW session;
    // browser secret stores opened, archives created. Needs Administrator.
    file_mon:            FileMonitor,
    /// NT device → drive letter ("\device\harddiskvolume3" → "C:"), and when read.
    device_map:          Vec<(String, String)>,
    device_map_at:       f64,
    /// P2: bursts of browser-store opens being judged.
    secrets:             crate::core::secrets_watch::SecretsWatch,
    /// U1: the previous "is my computer OK?" check (data/last_check.json).
    last_check:          crate::core::safety_check::LastCheckStore,
    /// U3: the open case's send-rate sample (case id, bytes, when, rate).
    case_rate:           Option<(String, u64, f64, Option<f64>)>,
    /// P3: clipboard listener thread, the swap gate, and its banners.
    clip_watch:          crate::core::clipboard_guard::ClipboardWatch,
    clip_guard:          crate::core::clipboard_guard::ClipGuard,
    clip_banners:        Vec<ClipBanner>,
    /// P4: camera/microphone use (registry watch), who is capturing now, the
    /// upload meter for just those programs, and captures already reported.
    capture:             crate::core::capture_watch::CaptureWatch,
    capture_now:         Vec<crate::core::capture_watch::InUse>,
    capture_meter:       crate::core::capture_watch::UploadMeter,
    capture_pids:        std::collections::HashSet<u32>,
    capture_gen:         u64,
    capture_reported:    std::collections::HashSet<String>,
    last_capture_tick:   f64,
    /// Visual-preview hook (`…:capture`): sample users shown by the chip only.
    preview_capture:     Vec<crate::core::capture_watch::InUse>,
    /// P5: startup-entry watch, its baseline, entries waiting for a verdict,
    /// and raised findings (the Action Center's "remove from startup").
    persist_watch:       crate::core::persistence::PersistWatch,
    persist_base:        crate::core::persistence::Baseline,
    persist_pending:     Vec<PersistPending>,
    persist_found:       Vec<(String, crate::core::persistence::Entry)>,
    /// P6: drive types per letter, and programs already reported.
    removable:           crate::core::removable::RemovableWatch,
    /// P7: archives made in staging places (file sensor), for EXFIL.
    staging:             crate::core::staging::StagingRing,
    /// P9: new programs' first 10 minutes, and the cards they became.
    probation:           crate::core::probation::ProbationBook,
    /// EXPOSURE learning: who uses each door, on which kind of network.
    door_usage:          crate::core::door_usage::DoorUsage,
    /// When the open doors were last counted as watched (UNIX).
    door_watch_at:       f64,
    /// "Turn the feature off" jobs (sc / net / reg, off the UI thread).
    feature_worker:      crate::core::feature_switch::FeatureWorker,
    /// Opt-in GeoIP update (DB-IP Lite), one at a time.
    geo_updater:         crate::core::geo_update::GeoUpdater,
    /// The window geometry last written (it's only written again on change).
    window_state_saved:  String,
    /// Frames never closer than one display refresh (input can arrive at 1 kHz).
    frame_cap:           crate::utils::frame_cap::FrameCap,
    /// Visual-preview hook (`…:storm`): request a frame every frame.
    preview_storm:       bool,
    last_probation_tick: f64,
    last_persist_tick:   f64,
    // DNS tunneling / exfiltration detector (ROADMAP.md #5) — fed by ETW DNS queries.
    dns_exfil:           DnsExfilDetector,
    // DNS provenance / direct-IP egress (DETECTION_BATCH1 #1) — which process
    // resolved which address; flags connections to addresses nobody resolved.
    dns_prov:            DnsProvenance,
    // DGA / NXDOMAIN burst (DETECTION_BATCH1 #3) — per-process failed lookups
    // of machine-generated domain names.
    dga:                 DgaDetector,
    // Upload-heavy flow / exfil inversion (DETECTION_BATCH1 #5) — per-process
    // send/receive balance vs each connection's ETW byte counts.
    exfil:               ExfilDetector,

    // WFP kernel callout link (WFP_KERNEL_PLAN.md) — inline connect control via
    // ts_wfp.sys. Optional: inert (is_available() == false) if the driver isn't
    // loaded. `kernel_mode` is the current posture; Observe (stealth) by default.
    kernel:              KernelLink,
    kernel_mode:         KernelMode,
    // True only if THIS session loaded the driver — so exit unloads it (§10.5);
    // an already-running (persistent / other-owner) driver is left alone.
    kernel_loaded_by_us: bool,

    // Saved filter presets (F9) — persisted to data/filters.json
    filter_presets:     Vec<FilterPreset>,
    preset_save_dialog: Option<String>, // Some(name-in-progress) while dialog open

    // Firewall rule viewer (F6)
    blocked_rules:      Vec<String>, // cached from firewall.list_rules()
    blocked_rules_tick: f64,         // last time a refresh was kicked off
    blocked_rules_rx:   Option<std::sync::mpsc::Receiver<Vec<String>>>, // in-flight refresh

    // Timeline threat markers (F10) — (unix timestamp, tag, message)
    alert_events: Vec<(f64, AlertTag, String)>,

    // Blocklist auto-refresh (F3) — true when stale + opted-in; fires on first frame
    auto_update_pending: bool,

    // Reverse-DNS (F1)
    dns:       DnsResolver,
    dns_cache: HashMap<String, String>, // ip → hostname ("" = looked up, no PTR)

    // GeoJSON vector overlay (F2) — polylines of [lon, lat] points
    geo_lines:       Option<Vec<GeoRing>>,        // 50m coastline + borders
    geo_lines_rx:    Option<std::sync::mpsc::Receiver<Vec<GeoRing>>>,
    geo_lines10:     Option<Vec<GeoRing>>,        // 10m coastline (lazy, high zoom)
    geo_lines10_rx:  Option<std::sync::mpsc::Receiver<Vec<GeoRing>>>,
}

// ── Blocklist background download ─────────────────────────────────

/// Sources for on-demand blocklist update.  All free, no credentials.
const BLOCKLIST_SOURCES: &[(&str, &str)] = &[
    ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset", "firehol_level1.netset"),
    ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset", "firehol_level2.netset"),
    ("https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "abuse_feodo.txt"),
    ("https://sslbl.abuse.ch/blacklist/sslipblacklist.txt", "abuse_sslbl.txt"),
    ("https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt", "ipsum.txt"),
    ("https://www.spamhaus.org/drop/drop.txt", "spamhaus_drop.txt"),
    ("https://www.spamhaus.org/drop/edrop.txt", "spamhaus_edrop.txt"),
    ("https://www.spamhaus.org/drop/asndrop.json", "spamhaus_asndrop.json"),
    ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/tor_exits.ipset", "tor_exits.txt"),
    ("https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/et_compromised.ipset", "emerging_threats.netset"),
];

#[derive(Debug)]
enum BlocklistMsg {
    Progress(String),
    Done { files: usize, entries: usize },
    Error(String),
}

/// A saved filter+search combination, persisted to data/filters.json.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct FilterPreset {
    name:        String,
    filter_mode: String, // FilterMode tag via to_tag/from_tag
    search:      String,
}

/// Opt-in blocklist auto-refresh config (data/auto_update.json).
/// Absent file or `enabled:false` keeps the app fully offline (air-gap default).
#[derive(serde::Deserialize)]
struct AutoUpdateCfg {
    #[serde(default)]
    enabled:    bool,
    #[serde(default = "default_check_days")]
    check_days: f64,
}

fn default_check_days() -> f64 { 7.0 }

/// Format a unix timestamp as local HH:MM:SS (used by the incident chain view).
fn fmt_hms(ts: f64) -> String {
    use chrono::{Local, TimeZone};
    Local.timestamp_opt(ts as i64, 0)
        .single()
        .map(|dt| dt.format("%H:%M:%S").to_string())
        .unwrap_or_default()
}

/// Like `fmt_hms`, but prefixes the date when `ts` is not from today — the log
/// persists across sessions, so a bare time is ambiguous for older entries.
fn fmt_when(ts: f64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(ts as i64, 0).single() {
        Some(dt) if dt.date_naive() == Local::now().date_naive() => dt.format("%H:%M:%S").to_string(),
        Some(dt) => dt.format("%m-%d %H:%M:%S").to_string(),
        None => String::new(),
    }
}

// ── Connection-graph render helpers ─────────────────────────────────
// The GRAPH tab is drawn with a raw egui::Painter, which has no additive
// blend mode. These small, side-effect-free helpers back the phosphor look
// (fake bloom, heat-decay, weighted/animated edges, focus dimming) and are
// unit-tested below; the drawing that calls them lives in `show_graph_tab`.

// ── Deferred file-verification waiters ─────────────────────────────

/// A connection classified while its binary's signature/hash was still being
/// verified in the background. Kept until the verdict lands so a masquerade /
/// IOC hit is raised even if the connection has already closed and been
/// pruned by then (the verdict can take longer than the 30 s CLOSED grace on
/// a busy first start).
struct SigWaiter {
    key:   ConnectionKey,
    pid:   u32,
    name:  String,
    chain: Vec<String>,
    /// The peer dialled in (a download check only judges outbound).
    inbound: bool,
    /// The connection's verdict can still be upgraded: not FOE, or FOE only
    /// via the spawn-chain rule (a masquerade verdict takes precedence, as it
    /// does inline in `check_process_integrity`).
    upgradable: bool,
}

/// A binary that lost its signature at a known path, re-verified once before
/// the alert: right after servicing, catalog verification can fail for a
/// moment, and a false 85-severity FOE on patch day would teach the user to
/// ignore the real one.
struct PendingSwap {
    sha:        String,
    old_signer: String,
    old_sha:    String,
    severity:   u8,
    due:        f64,
    requested:  bool,
}

/// Seconds before a lost signature is re-verified, and how long to wait for
/// that answer before alerting on the first verdict alone.
const SWAP_CONFIRM_SECS: f64 = 120.0;
/// How long a detection keeps its program out of ROUTINE.
const FLAG_SECS: f64 = 1800.0;
/// `verdict_reason` of a trusted-by-name program held back until its
/// signature verdict proves it's the program you trusted.
const FRIEND_PROCESS_PENDING: &str = "friend-process: waiting for the signature check";
const FRIEND_PROCESS_MISMATCH: &str = "friend-process: this copy isn't the program you trusted";
const SWAP_CONFIRM_GIVE_UP_SECS: f64 = 600.0;

// ── GRAPH tab logical model (cached between frames) ────────────────

#[derive(PartialEq)]
enum GKind { Home, Process, Ip, Country }
struct GMeta {
    kind:    GKind,
    label:   String,
    cls:     Classification,
    count:   u32,
    // IP-only fields (empty/zero for other kinds):
    ip:      String,
    process: String,
    pid:     u32,
    port:    u16,
    org:     String,
    country: String,
    cc:      String, // raw country code (for cluster-hull grouping)
    is_foe:  bool,
    honeypot: bool,
    policy:  bool,
    last_seen: f64,  // max last_seen over the node's records (heat decay)
    /// IP nodes: every connection to it is ROUTINE (explained) — drawn quiet (G8).
    routine: bool,
}

/// Key for a graph edge `a → b` (or a node, as `graph_edge_key("", id)`) in
/// `graph_rates`: a 64-bit FNV-1a over both ids — no per-frame String clones.
fn graph_edge_key(a: &str, b: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in a.bytes().chain(std::iter::once(0xff)).chain(b.bytes()) {
        h ^= byte as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

/// The GRAPH tab's logical model, shared by `Rc` between the cache and the
/// frame that draws it (so drawing can keep mutating `self`).
struct GraphModel {
    meta:         HashMap<String, GMeta>,
    node_ids:     Vec<String>,
    edge_list:    Vec<(String, String, u32)>,
    edge_pairs:   Vec<(String, String)>,
    max_w:        u32,
    max_ip_count: u32,
    truncated:    usize,
    /// (records_gen, group_country) it was built from.
    key:          (u64, bool),
    built_at:     f64,
    /// Order-independent hash of the node + edge sets (physics wake-up key).
    topo_sig:     u64,
}

/// How long (seconds) a node/edge stays "hot" after its last activity before
/// it decays to the visibility floor.
const GRAPH_HEAT_WINDOW_SECS: f32 = 90.0;
/// Radians/sec of the active-foe threat-ring pulse.
const GRAPH_PULSE_RATE: f32 = 3.2;

/// Faux phosphor bloom: egui has no additive blending, so fake a glow by
/// stacking translucent circles of increasing radius / decreasing alpha
/// *under* the solid core. `strength` (0..1) scales the whole glow so a stale
/// or dimmed node glows fainter. Keep `layers` ≤3 — this runs per node/dot.
fn graph_glow(painter: &egui::Painter, c: egui::Pos2, base_r: f32,
              color: egui::Color32, layers: u8, strength: f32) {
    let layers = layers.max(1);
    for i in (1..=layers).rev() {
        let r = base_r + i as f32 * 2.4;
        let a = (26.0 * strength.clamp(0.0, 1.0) * (i as f32 / layers as f32))
            .clamp(0.0, 255.0) as u8;
        if a == 0 { continue; }
        painter.circle_filled(
            c, r,
            egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a),
        );
    }
}

/// "Heat that cools": 1.0 for something touched right now, decaying linearly to
/// a floor of 0.28 once it is `GRAPH_HEAT_WINDOW_SECS` stale. `now`/`last` are
/// unix seconds. The floor keeps stale-but-present nodes from vanishing.
fn graph_heat(now: f64, last: f64) -> f32 {
    (1.0 - ((now - last) as f32 / GRAPH_HEAT_WINDOW_SECS)).clamp(0.28, 1.0)
}

/// Tiny deterministic FNV-1a hash of a node id, used to phase-offset flow dots
/// so every edge doesn't pulse in lockstep.
fn graph_hash(s: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    h
}

/// Edge stroke width from a connection weight normalised against the busiest
/// edge (Arachnia's `line_w = 0.5 + strength*2`), clamped to a sane maximum.
fn graph_edge_width(w: u32, max_w: u32) -> f32 {
    let s = if max_w == 0 { 0.0 } else { w as f32 / max_w as f32 };
    (0.5 + s * 2.0).clamp(0.5, 3.0)
}

/// The focused node plus every id directly sharing an edge with it — the 1-hop
/// neighbourhood in our shallow HOME→proc→IP star. Backs focus-mode dimming.
fn graph_neighborhood(focus: &str, edges: &[(String, String, u32)])
    -> std::collections::HashSet<String>
{
    let mut set = std::collections::HashSet::new();
    set.insert(focus.to_string());
    for (a, b, _) in edges {
        if a == focus { set.insert(b.clone()); }
        if b == focus { set.insert(a.clone()); }
    }
    set
}


/// HEAT color ramp (gray → yellow → red) for a normalised metric `t∈[0,1]`,
/// used by the graph's HEAT color mode to encode node degree.
fn graph_heat_ramp(t: f32) -> egui::Color32 {
    let t = t.clamp(0.0, 1.0);
    let lerp = |a: u8, b: u8, f: f32| (a as f32 + (b as f32 - a as f32) * f).round() as u8;
    let (g, y, r) = ((120u8, 120u8, 110u8), (230u8, 200u8, 80u8), (230u8, 70u8, 60u8));
    if t < 0.5 {
        let f = t / 0.5;
        egui::Color32::from_rgb(lerp(g.0, y.0, f), lerp(g.1, y.1, f), lerp(g.2, y.2, f))
    } else {
        let f = (t - 0.5) / 0.5;
        egui::Color32::from_rgb(lerp(y.0, r.0, f), lerp(y.1, r.1, f), lerp(y.2, r.2, f))
    }
}

/// Cubic smoothstep `t²(3−2t)`, clamped — drives the node spawn-in reveal.
fn graph_smoothstep(t: f32) -> f32 {
    let t = t.clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

/// Convex hull of `pts` by gift-wrapping (Jarvis march). Returns the hull
/// vertices in order; passes through inputs of <3 points. O(n·h) — fine for the
/// small per-country point sets it runs on.
fn graph_convex_hull(pts: &[egui::Pos2]) -> Vec<egui::Pos2> {
    if pts.len() < 3 { return pts.to_vec(); }
    // Start at the leftmost (then lowest) point — guaranteed on the hull.
    let mut start = 0;
    for i in 1..pts.len() {
        if pts[i].x < pts[start].x
            || (pts[i].x == pts[start].x && pts[i].y < pts[start].y) {
            start = i;
        }
    }
    let mut hull = Vec::new();
    let mut p = start;
    loop {
        hull.push(pts[p]);
        let mut q = (p + 1) % pts.len();
        for r in 0..pts.len() {
            // Pick the point that is most counter-clockwise from p→q.
            let cross = (pts[q].x - pts[p].x) * (pts[r].y - pts[p].y)
                      - (pts[q].y - pts[p].y) * (pts[r].x - pts[p].x);
            if cross < 0.0 { q = r; }
        }
        p = q;
        if p == start || hull.len() > pts.len() { break; }
    }
    hull
}

/// Absolute area of a simple polygon via the shoelace formula. Used to reject
/// degenerate (near-collinear) hull slivers before drawing a cluster island.
fn graph_polygon_area(pts: &[egui::Pos2]) -> f32 {
    if pts.len() < 3 { return 0.0; }
    let mut a = 0.0;
    for i in 0..pts.len() {
        let j = (i + 1) % pts.len();
        a += pts[i].x * pts[j].y - pts[j].x * pts[i].y;
    }
    (a * 0.5).abs()
}

/// Zoom + pan that frames the whole layout into ~80% of `rect`, centred. Used by
/// the graph's RESET VIEW button and the one-shot auto-fit on first build.
fn graph_fit_view(g: &GraphLayout, rect: egui::Rect) -> (f32, egui::Vec2) {
    match g.bounds() {
        Some((min, max)) => {
            let w = (max.x - min.x).max(1.0);
            let h = (max.y - min.y).max(1.0);
            let z = (rect.width() * 0.8 / w).min(rect.height() * 0.8 / h).clamp(0.25, 4.0);
            let centroid = egui::vec2((min.x + max.x) * 0.5, (min.y + max.y) * 0.5);
            (z, -centroid * z)
        }
        None => (1.0, egui::Vec2::ZERO),
    }
}

/// Card chrome colors, shared by every dashboard card so the grid reads as one
/// surface.
const DASH_CARD_BG:     egui::Color32 = egui::Color32::from_rgb(13, 14, 10);
const DASH_CARD_BORDER: egui::Color32 = egui::Color32::from_rgb(48, 44, 30);
const DASH_RULE:        egui::Color32 = egui::Color32::from_rgb(38, 35, 24);
const DASH_TRACK:       egui::Color32 = egui::Color32::from_rgb(30, 28, 18); // bar backgrounds

/// Content width for one card in a `cols`-column dashboard row, derived from the
/// live available width so rows are fully deterministic (each framed card adds
/// ~24px of horizontal margin). Floored, with a small minimum so a card can
/// never collapse to nothing.
fn dash_col_w(ui: &egui::Ui, cols: usize, gap: f32) -> f32 {
    let cols = cols.max(1) as f32;
    ((ui.available_width() - cols * 24.0 - (cols - 1.0) * gap) / cols).floor().max(56.0)
}

/// Render a DASHBOARD card: a bordered surface with a left **accent bar** (a
/// semantic status color), a gold title, a rule, and `content_w`×`min_height`
/// content area. Built on `egui::Frame` (proven chrome) but only ever placed in
/// an explicit `ui.horizontal` row — never `horizontal_wrapped`, which
/// mis-measured framed content and silently dropped cards off the row.
///
/// Returns the card's *natural* content height (what the body needed, before
/// `min_height` stretched it). The dashboard feeds each row's max natural
/// height back in as next frame's `min_height`, so every card in a row renders
/// the same height (the old fixed minimums let content overflow unevenly —
/// ragged card bottoms), and spare window height is shared across rows.
fn dash_card(ui: &mut egui::Ui, content_w: f32, min_height: f32, accent: egui::Color32,
             title: &str, body: impl FnOnce(&mut egui::Ui)) -> f32 {
    dash_card_ext(ui, content_w, min_height, accent, title, |_| {}, body)
}

/// `dash_card` with something beside the title (e.g. the hero's
/// IS MY COMPUTER OK? button), on the title's own line.
fn dash_card_ext(ui: &mut egui::Ui, content_w: f32, min_height: f32, accent: egui::Color32,
                 title: &str, header: impl FnOnce(&mut egui::Ui), body: impl FnOnce(&mut egui::Ui)) -> f32 {
    let mut natural = 0.0;
    let inner = egui::Frame::default()
        .fill(DASH_CARD_BG)
        .stroke(egui::Stroke::new(1.0_f32, DASH_CARD_BORDER))
        .rounding(egui::Rounding::same(5.0))
        .inner_margin(egui::Margin { left: 13.0, right: 11.0, top: 9.0, bottom: 10.0 })
        .show(ui, |ui| {
            ui.set_width(content_w);
            ui.set_min_height(min_height);
            // Tight rhythm inside cards — the row gap (12px) was leaking in
            // here and made every stat line float.
            ui.spacing_mut().item_spacing = egui::vec2(6.0, 4.0);
            let v = ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(title).monospace().size(theme::FS_SM)
                        .color(theme::COLOR_GOLD_BRIGHT).strong());
                    header(ui);
                });
                ui.add_space(1.0);
                let sep_y = ui.cursor().top();
                ui.painter().hline(ui.max_rect().x_range(), sep_y,
                    egui::Stroke::new(1.0_f32, DASH_RULE));
                ui.add_space(5.0);
                body(ui);
            });
            natural = v.response.rect.height();
        });
    // Accent bar over the card's left edge (drawn after so it sits on the border).
    let r = inner.response.rect;
    ui.painter().rect_filled(
        egui::Rect::from_min_size(r.min, egui::vec2(3.0, r.height())),
        egui::Rounding { nw: 5.0, sw: 5.0, ne: 0.0, se: 0.0 }, accent);
    natural
}

/// A big "hero" number with a small caption to its right (for the card headline).
fn dash_hero(ui: &mut egui::Ui, value: &str, label: &str, color: egui::Color32) {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(value).monospace().size(30.0).color(color).strong());
        ui.add_space(5.0);
        ui.vertical(|ui| {
            ui.add_space(12.0);
            ui.label(egui::RichText::new(label).monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
        });
    });
}

/// A "LABEL ........ value" row (value right-aligned) inside a dashboard card,
/// with a faint dotted leader so the eye tracks label → value across the gap.
fn dash_stat(ui: &mut egui::Ui, label: &str, value: &str, color: egui::Color32) -> egui::Response {
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(label).monospace().size(theme::FS_SM)
            .color(egui::Color32::from_rgb(125, 122, 110)));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(egui::RichText::new(value).monospace().size(12.0).color(color).strong());
        });
    }).response
}

/// Draw a filled area-under-line sparkline of `samples` into `rect`. The area is
/// tessellated into per-segment convex trapezoids (robust for a concave y=f(x)
/// profile), topped by the line and a marker on the latest sample.
fn dash_sparkline(painter: &egui::Painter, rect: egui::Rect, samples: &[f32],
                  line: egui::Color32, fill: egui::Color32) {
    if samples.len() < 2 { return; }
    let n = samples.len();
    let max_v = samples.iter().copied().fold(0.0_f32, f32::max).max(0.001);
    let x_of = |i: usize| rect.left() + rect.width() * (i as f32 / (n - 1) as f32);
    let y_of = |v: f32|  rect.bottom() - (v / max_v).clamp(0.0, 1.0) * (rect.height() - 2.0);
    for i in 0..n - 1 {
        let (x0, x1) = (x_of(i), x_of(i + 1));
        let (y0, y1) = (y_of(samples[i]), y_of(samples[i + 1]));
        painter.add(egui::Shape::convex_polygon(
            vec![egui::pos2(x0, rect.bottom()), egui::pos2(x0, y0),
                 egui::pos2(x1, y1), egui::pos2(x1, rect.bottom())],
            fill, egui::Stroke::NONE));
    }
    let pts: Vec<egui::Pos2> = (0..n).map(|i| egui::pos2(x_of(i), y_of(samples[i]))).collect();
    painter.add(egui::Shape::line(pts, egui::Stroke::new(1.4_f32, line)));
    let last = egui::pos2(x_of(n - 1), y_of(samples[n - 1]));
    painter.circle_filled(last, 2.2, line);
}

/// Draw a horizontal proportion bar split into weighted colored segments over a
/// dark track. Zero-total renders just the track.
fn dash_stacked_bar(painter: &egui::Painter, rect: egui::Rect, segs: &[(usize, egui::Color32)]) {
    let rounding = egui::Rounding::same(2.0);
    painter.rect_filled(rect, rounding, DASH_TRACK);
    let total: usize = segs.iter().map(|(c, _)| *c).sum();
    if total == 0 { return; }
    let mut x = rect.left();
    for (c, col) in segs {
        if *c == 0 { continue; }
        let w = rect.width() * (*c as f32 / total as f32);
        painter.rect_filled(
            egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(w, rect.height())),
            egui::Rounding::ZERO, *col);
        x += w;
    }
}


// ── Geo map support types ──────────────────────────────────────────

/// A GeoJSON polyline with its lon/lat bounding box precomputed at load, so
/// the map can cull off-screen rings *before* projecting any points.
pub(crate) struct GeoRing {
    bbox: [f32; 4], // min_lon, min_lat, max_lon, max_lat
    pts:  Vec<[f32; 2]>,
}

fn rings_with_bbox(lines: Vec<Vec<[f32; 2]>>) -> Vec<GeoRing> {
    lines.into_iter().map(|pts| {
        let mut bb = [f32::MAX, f32::MAX, f32::MIN, f32::MIN];
        for p in &pts {
            bb[0] = bb[0].min(p[0]); bb[1] = bb[1].min(p[1]);
            bb[2] = bb[2].max(p[0]); bb[3] = bb[3].max(p[1]);
        }
        GeoRing { bbox: bb, pts }
    }).collect()
}

/// One remote endpoint on the map (aggregated per IP).
struct MapNode {
    lat: f32, lon: f32, cls: Classification,
    ip: String, process: String, org: String, country: String,
    /// Currently connected (vs. only in the recent log).
    live: bool,
    /// Live connection count to this IP.
    conns: usize,
    /// GeoIP resolved no city: the point is its country- or region-level
    /// default, not the host's real location — e.g. every country-only US IP
    /// stacks on the same spot in Kansas (±1000 km). Flagged so it isn't
    /// mistaken for a real position.
    approx: bool,
    /// GeoIP's own accuracy radius for the point, km (0 = not given).
    accuracy_km: u16,
    /// Every live connection to it is ROUTINE (explained by the evidence).
    routine: bool,
    /// Bytes per second (up, down) over the last refresh, from ETW — the map's
    /// motion follows real traffic (G8).
    up_bps: f32,
    down_bps: f32,
    /// A live connection to it was opened from outside (U5).
    inbound: bool,
    /// The focused program (U7) reached it (live or in the log), its live
    /// connections here, and its bytes/s here.
    focused: bool,
    focus_conns: usize,
    focus_bps: f32,
}

/// Packets drawn along a live arc and their speed, from its traffic (G8):
/// idle carries nothing, a trickle one slow packet, a busy flow several fast
/// ones. `None` traffic (no ETW) carries nothing: motion would claim a flow
/// we can't see, and would keep the map drawing for no reason.
fn map_flow_packets(bps: Option<f32>) -> (usize, f32) {
    match bps {
        None => (0, 0.0),
        Some(b) if b < 1.0 => (0, 0.0),
        Some(b) => {
            let tier = b.log10().clamp(0.0, 7.0); // 1 B/s .. 10 MB/s
            (1 + (tier / 2.5) as usize, 0.15 + tier * 0.12)
        }
    }
}

/// Map severity order for picking a cluster's color: FOE > UNKNOWN > FRIEND.
fn map_cls_rank(c: Classification) -> u8 {
    match c { Classification::Friend => 0, Classification::Unknown => 1, Classification::Foe => 2 }
}

// Baked-in simplified continent outlines (lat, lon) — drawn only until the
// Natural-Earth GeoJSON parse lands, or if data/ne_cache is missing.
// North America
const NA: &[(f32,f32)] = &[
    (71.4,-156.5),(70.5,-148.0),(70.0,-143.0),(68.0,-141.0),
    (66.0,-140.0),(61.0,-141.0),(60.0,-146.0),(59.5,-151.0),(58.0,-153.0),
    (55.0,-160.0),(54.0,-164.0),(55.0,-162.0),(56.0,-159.0),(57.0,-154.0),
    (58.5,-152.0),(60.0,-148.0),(59.0,-138.0),(57.0,-136.0),(54.5,-130.5),
    (50.0,-128.0),(49.0,-124.5),(47.5,-122.5),(42.5,-124.5),(38.0,-123.0),
    (35.5,-120.5),(34.5,-120.0),(33.0,-117.0),(29.0,-118.0),(22.5,-110.0),
    (20.0,-105.0),(17.5,-101.0),(15.0,-92.0),(13.5,-90.0),(9.0,-79.5),
    (8.5,-77.5),(10.0,-83.5),(11.0,-82.0),(14.0,-83.5),(15.5,-87.0),
    (16.5,-88.5),(18.0,-88.0),(21.0,-87.0),(21.5,-86.5),(24.0,-80.5),
    (25.0,-80.0),(25.0,-81.5),(26.0,-82.0),(28.5,-81.0),(30.5,-81.5),
    (34.0,-77.5),(35.5,-75.5),(36.5,-76.0),(37.0,-76.0),(38.0,-75.5),
    (40.5,-74.0),(41.0,-72.0),(41.5,-70.0),(42.0,-70.0),(43.5,-70.5),
    (44.5,-66.5),(45.5,-64.5),(46.5,-64.0),(47.5,-53.5),(49.5,-54.0),
    (50.5,-57.5),(51.0,-56.0),(52.0,-55.5),(53.5,-56.5),(55.5,-60.0),
    (57.0,-62.0),(58.0,-68.0),(58.5,-64.0),(60.0,-64.0),(61.0,-65.5),
    (62.5,-65.0),(63.5,-68.5),(64.0,-76.5),(65.5,-84.0),(67.0,-86.5),
    (68.5,-86.0),(70.0,-83.0),(71.5,-81.0),(72.0,-76.0),(73.0,-70.0),
    (73.0,-68.0),(72.5,-64.0),(72.0,-62.0),(70.0,-59.0),(68.5,-66.0),
    (69.5,-75.0),(70.5,-78.0),(72.5,-80.0),(74.0,-87.0),(73.5,-95.0),
    (73.0,-105.0),(72.5,-112.0),(73.0,-120.0),(73.5,-128.0),(73.0,-136.0),
    (72.0,-140.0),(71.4,-156.5),
];
// Greenland
const GL: &[(f32,f32)] = &[
    (83.5,-30.0),(82.5,-16.0),(81.0,-18.0),(78.0,-18.0),(75.5,-20.0),
    (73.0,-21.0),(70.5,-22.5),(70.0,-25.0),(71.5,-28.0),(72.5,-27.0),
    (74.0,-22.0),(74.5,-24.0),(75.0,-29.0),(76.5,-35.0),(80.0,-40.0),
    (82.0,-46.0),(83.0,-48.0),(84.0,-44.0),(83.5,-30.0),
];
// South America
const SA: &[(f32,f32)] = &[
    (12.5,-71.5),(12.0,-73.5),(11.0,-74.0),(10.0,-75.5),(9.5,-76.0),
    (8.0,-77.5),(6.5,-77.5),(4.5,-77.5),(2.0,-79.0),(1.5,-80.5),
    (-2.0,-81.0),(-5.0,-81.0),(-8.0,-80.5),(-10.5,-77.5),(-13.5,-76.0),
    (-17.0,-75.5),(-18.5,-71.0),(-20.0,-70.0),(-23.0,-70.5),(-27.0,-71.0),
    (-30.0,-71.5),(-33.5,-71.5),(-38.0,-73.5),(-42.5,-73.5),(-45.0,-75.0),
    (-47.5,-75.0),(-51.5,-69.0),(-54.0,-67.0),(-55.5,-66.5),(-54.0,-65.0),
    (-52.0,-68.5),(-45.5,-65.5),(-42.0,-63.5),(-38.5,-59.5),(-35.5,-56.5),
    (-34.5,-52.5),(-28.5,-48.5),(-23.0,-43.0),(-22.0,-41.0),(-20.5,-40.0),
    (-18.0,-39.0),(-14.5,-39.0),(-12.0,-37.5),(-10.5,-37.0),(-10.0,-36.5),
    (-8.5,-35.5),(-6.0,-35.0),(-3.5,-35.0),(-1.0,-34.5),(2.5,-51.0),
    (4.5,-51.5),(4.5,-52.0),(3.0,-53.0),(2.0,-52.5),(1.5,-50.0),
    (4.5,-57.5),(5.5,-57.5),(6.5,-59.0),(7.5,-60.5),(8.5,-62.0),
    (10.5,-62.0),(11.0,-64.0),(12.5,-71.5),
];
// Europe (west/south only)
const EU: &[(f32,f32)] = &[
    (71.0,28.0),(70.5,25.5),(70.0,21.0),(69.5,19.0),(68.5,17.5),
    (67.0,14.5),(65.5,14.0),(64.5,14.5),(64.0,16.0),(63.0,14.5),
    (62.0,5.5),(60.5,5.0),(58.5,5.5),(57.5,8.0),(55.5,10.0),
    (54.5,10.0),(55.0,9.0),(55.5,8.5),(57.5,10.5),(59.0,10.5),
    (58.0,7.5),(57.0,8.0),(56.0,9.5),(55.5,12.5),(54.5,12.0),
    (54.5,10.5),(54.5,9.0),(53.5,8.5),(52.5,5.0),(51.5,3.5),
    (51.5,2.5),(51.0,1.5),(50.0,1.5),(49.5,-0.5),(49.0,-2.5),
    (47.5,-4.5),(47.0,-2.0),(46.5,-2.0),(45.5,-1.0),(43.5,-2.0),
    (43.5,-8.5),(42.0,-9.5),(40.5,-8.5),(38.5,-9.5),(37.0,-8.5),
    (36.5,-6.5),(36.0,-5.5),(36.5,-3.0),(37.5,-0.5),(38.5,-0.5),
    (39.0,0.5),(40.5,0.5),(41.5,2.5),(43.0,3.0),(43.5,5.5),
    (43.0,6.0),(43.5,7.5),(44.0,8.0),(44.0,9.5),(43.5,13.5),
    (41.5,12.5),(38.5,16.0),(38.0,15.5),(37.0,15.5),(37.5,14.5),
    (36.5,14.0),(35.5,12.5),(37.5,11.0),(38.0,12.5),(41.5,12.5),
    (43.0,13.5),(44.0,14.5),(43.5,16.5),(42.5,18.0),(41.0,19.5),
    (40.0,19.5),(39.5,20.5),(38.5,20.5),(37.5,21.5),(37.0,22.5),
    (36.5,23.0),(36.5,22.0),(36.5,23.5),(37.5,25.0),(38.0,24.0),
    (38.0,23.0),(37.5,22.5),(39.0,22.5),(40.5,23.0),(40.5,21.5),
    (41.5,20.5),(42.5,18.0),(41.5,19.5),(41.5,20.5),(43.5,18.0),
    (44.0,17.0),(45.0,16.5),(45.0,15.5),(44.5,13.5),(45.0,14.0),
    (45.5,13.5),(46.0,13.5),(46.5,12.0),(47.0,13.0),(48.0,13.5),
    (48.5,17.0),(48.0,17.5),(47.5,18.5),(47.0,19.5),(46.5,21.0),
    (46.5,22.0),(46.0,23.5),(44.5,28.5),(44.0,29.5),(43.0,29.5),
    (42.0,28.5),(41.5,28.0),(41.0,29.0),(41.5,36.0),(42.0,41.5),
    (43.0,41.0),(43.5,40.0),(42.0,44.5),(44.5,41.5),(43.5,47.5),
    (44.5,48.0),(47.5,40.0),(55.5,38.0),(56.0,38.5),(55.5,37.5),
    (56.0,33.0),(59.5,24.5),(60.0,24.0),(60.0,24.5),(60.5,22.0),
    (61.5,21.0),(60.5,19.5),(62.0,17.5),(63.5,14.5),(65.0,17.0),
    (65.5,22.0),(65.5,24.0),(68.0,27.0),(71.0,28.0),
];
// Africa
const AF: &[(f32,f32)] = &[
    (37.5,9.0),(37.0,10.5),(36.0,10.5),(35.5,11.0),(34.5,11.5),
    (33.5,11.5),(31.5,15.5),(30.5,32.5),(29.5,34.5),(28.5,33.5),
    (27.0,34.0),(22.0,37.0),(18.0,41.5),(15.5,42.0),(12.0,44.5),
    (11.5,43.5),(11.0,43.0),(11.5,41.5),(12.0,41.5),(11.5,40.5),
    (9.0,40.0),(9.5,44.0),(11.0,51.5),(11.0,42.5),(8.0,41.0),
    (4.5,42.5),(2.0,42.0),(1.5,41.5),(0.5,41.5),(-1.5,40.5),
    (-4.5,40.0),(-4.5,39.5),(-11.0,37.5),(-14.5,36.0),(-16.0,35.0),
    (-17.0,33.5),(-24.0,24.0),(-26.0,15.0),(-22.5,14.5),(-17.0,13.0),
    (-17.0,15.0),(-16.0,17.0),(-17.5,20.0),(-18.0,25.0),(-20.5,30.5),
    (-22.5,35.0),(-22.0,36.0),(-23.5,36.0),(-24.0,35.5),(-25.5,33.0),
    (-26.5,33.0),(-28.0,32.5),(-30.0,31.0),(-34.0,26.5),(-34.5,20.0),
    (-33.0,17.5),(-32.5,17.0),(-29.0,17.0),(-28.0,16.5),(-18.0,12.5),
    (-15.0,11.5),(-13.5,12.5),(-12.0,14.5),(-8.0,13.0),(-6.5,5.0),
    (-3.5,1.5),(1.5,1.5),(4.5,2.5),(4.5,3.5),(5.0,4.0),(6.5,2.5),
    (6.0,1.5),(5.5,0.5),(5.5,-0.5),(5.0,-2.5),(4.5,-4.5),(3.5,-7.5),
    (4.5,-7.5),(5.0,-8.5),(5.0,-10.5),(5.5,-11.5),(6.0,-10.5),(7.5,-13.0),
    (9.0,-15.5),(11.0,-17.0),(14.5,-17.5),(12.5,-16.5),(12.5,-15.0),
    (13.0,-16.5),(15.0,-17.0),(16.0,-16.5),(17.0,-15.0),(20.5,-17.0),
    (21.0,-17.5),(24.0,-15.0),(24.0,-16.0),(26.0,-14.5),(28.0,-13.0),
    (31.0,-10.0),(32.0,-9.0),(34.5,-14.0),(35.0,-17.0),(37.5,-11.0),
    (38.0,-12.0),(40.5,-12.5),(41.5,-12.0),(40.5,-10.5),(38.5,-8.5),
    (36.5,-7.5),(34.0,-6.5),(32.5,-3.0),(33.0,-1.0),(35.0,3.0),
    (36.0,2.5),(35.5,4.5),(36.5,5.5),(37.0,7.0),(38.5,9.5),(37.5,9.0),
];
// Asia (Eurasia east half)
const ASIA_E: &[(f32,f32)] = &[
    (42.0,41.5),(42.5,47.5),(43.5,51.0),(44.5,50.5),(46.0,48.5),
    (47.5,47.5),(49.5,47.0),(50.0,47.5),(51.5,51.0),(54.0,55.5),
    (56.0,59.5),(60.5,60.0),(63.5,66.0),(65.5,71.0),(68.0,74.0),
    (70.5,72.0),(72.5,72.5),(73.5,80.0),(75.0,85.5),(73.5,80.0),
    (73.5,105.0),(72.5,113.0),(70.0,125.0),(69.5,135.0),(66.5,140.0),
    (63.5,141.0),(60.5,162.0),(60.0,163.5),(59.0,163.5),(57.5,160.0),
    (57.0,157.0),(54.5,161.0),(53.0,159.5),(52.5,157.0),(53.5,142.0),
    (51.0,141.0),(48.5,140.0),(47.0,138.5),(44.0,132.0),(44.5,136.0),
    (43.0,134.0),(43.5,132.0),(41.0,129.0),(40.5,130.0),(38.5,128.0),
    (38.0,125.0),(39.5,122.5),(37.5,122.0),(35.5,120.0),(32.5,121.0),
    (31.5,121.5),(30.5,122.0),(28.5,121.0),(24.5,118.5),(22.5,114.0),
    (21.5,110.0),(20.5,110.5),(19.5,110.5),(18.0,109.5),(18.5,108.5),
    (19.5,108.5),(21.5,110.5),(22.0,113.5),(22.0,114.5),(21.5,112.0),
    (20.0,110.0),(19.0,110.0),(17.5,108.5),(15.5,108.5),(11.0,108.5),
    (10.5,107.0),(11.5,107.0),(10.5,104.0),(5.0,103.0),(1.5,104.5),
    (1.5,103.5),(2.5,103.5),(3.5,103.5),(5.5,102.5),(5.5,101.5),
    (5.0,98.0),(4.0,96.0),(2.5,95.5),(1.0,97.5),(0.5,99.0),
    (-0.5,99.0),(-3.0,104.5),(-1.5,101.0),(-2.5,99.5),(-4.0,103.0),
    (-8.0,115.0),(-8.5,115.5),(-8.5,116.5),(-8.0,117.5),(-8.5,119.5),
    (-9.5,119.5),(-10.0,124.0),(-8.5,126.0),(-6.5,131.5),(-5.5,133.0),
    (-5.5,136.0),(-4.0,136.5),(-3.0,137.5),(-2.5,140.5),(-4.0,142.0),
    (-6.0,144.5),(-8.0,146.0),(-8.5,148.5),(-10.0,150.5),(-9.5,151.0),
    (-11.5,150.5),(-9.0,148.5),(-10.0,145.5),(-9.0,143.0),(-7.5,143.5),
    (-5.5,143.0),(-4.0,145.0),(-2.0,147.0),(0.5,148.5),(1.5,139.5),
    (1.5,138.5),(1.0,137.0),(2.0,135.5),(0.5,132.0),(0.5,130.5),
    (1.0,128.5),(1.0,127.5),(2.0,128.0),(3.0,126.5),(3.5,125.5),
    (1.5,125.0),(1.0,124.5),(1.0,122.5),(2.0,120.5),(1.5,120.0),
    (3.5,118.0),(3.5,117.0),(2.5,117.0),(2.5,116.5),(4.5,118.5),
    (7.5,117.0),(6.5,116.5),(5.0,115.5),(4.0,113.0),(4.5,112.0),
    (5.5,115.5),(7.0,117.0),(8.5,117.5),(10.0,118.0),(11.5,122.0),
    (14.5,121.5),(16.5,122.5),(18.5,122.5),(18.5,120.5),(16.0,120.0),
    (15.5,117.5),(14.0,117.5),(12.5,118.0),(11.5,119.0),(12.0,122.0),
    (14.0,125.0),(16.5,122.0),(18.5,122.5),(14.5,120.5),(12.5,123.0),
    (13.5,123.5),(11.0,119.5),(10.0,118.5),(7.5,117.5),(3.0,116.0),
    (1.5,110.5),(4.5,108.0),(8.5,107.5),(10.5,103.0),(10.0,101.0),
    (13.0,99.5),(13.5,100.5),(15.5,98.0),(16.0,98.5),(17.5,97.5),
    (20.0,92.5),(21.0,92.5),(23.0,90.5),(21.5,92.0),(22.0,90.5),
    (22.5,88.5),(21.5,88.0),(21.0,86.5),(20.5,85.5),(19.5,84.5),
    (17.0,82.5),(15.5,80.5),(13.5,80.5),(12.5,80.5),(10.5,79.5),
    (8.5,77.5),(8.0,77.0),(7.5,76.5),(8.0,77.5),(8.5,78.5),
    (9.5,78.5),(10.5,79.5),(11.0,77.5),(11.5,75.0),(12.5,75.0),
    (14.5,74.0),(16.5,73.0),(18.5,73.0),(19.5,73.0),(20.5,73.0),
    (22.0,72.0),(22.5,70.5),(22.5,69.5),(22.5,68.5),(23.5,68.5),
    (23.0,66.5),(24.5,66.5),(24.0,61.5),(25.0,62.0),(22.5,58.5),
    (23.5,57.5),(23.0,57.0),(24.0,57.5),(24.0,56.0),(23.5,58.5),
    (22.0,58.5),(16.0,54.5),(15.0,51.0),(12.5,44.5),(12.0,44.5),
    (22.0,37.0),(29.5,34.5),(30.5,32.5),(31.5,34.5),(32.0,34.5),
    (33.0,35.0),(35.5,36.5),(36.5,36.0),(37.0,36.0),(38.5,39.5),
    (40.5,43.5),(41.0,41.5),(42.0,41.5),
];
// Australia
const AUS: &[(f32,f32)] = &[
    (-13.5,130.5),(-12.5,131.5),(-12.0,130.5),(-11.5,130.0),
    (-12.0,135.5),(-13.5,136.5),(-12.5,136.0),(-11.5,136.5),
    (-12.5,137.5),(-14.0,137.5),(-13.5,136.0),(-12.5,135.5),
    (-14.5,135.0),(-14.0,136.5),(-15.0,137.5),(-12.5,141.5),
    (-16.5,145.5),(-18.5,147.0),(-20.5,148.5),(-22.0,150.0),
    (-24.0,151.5),(-25.5,153.0),(-28.0,153.5),(-31.5,153.0),
    (-34.0,151.5),(-37.5,150.0),(-38.0,148.0),(-38.0,146.5),
    (-36.5,135.0),(-35.0,136.5),(-35.0,137.0),(-35.0,138.5),
    (-35.5,138.5),(-37.5,140.0),(-38.5,140.0),(-38.5,145.0),
    (-39.0,146.5),(-40.5,148.0),(-41.0,148.0),(-43.5,147.0),
    (-43.5,146.0),(-41.0,145.0),(-40.5,144.5),(-39.0,143.5),
    (-38.5,143.0),(-38.0,142.0),(-38.5,141.5),(-38.5,140.5),
    (-37.5,139.5),(-36.0,137.0),(-35.5,137.0),(-35.5,136.5),
    (-36.0,135.5),(-36.5,136.5),(-37.0,136.5),(-35.5,136.0),
    (-35.0,137.5),(-31.5,133.5),(-30.5,115.0),(-23.5,114.0),
    (-22.5,114.0),(-22.0,114.5),(-21.0,115.0),(-20.5,116.5),
    (-21.5,116.5),(-21.5,118.5),(-19.5,120.5),(-18.5,121.5),
    (-19.0,121.5),(-19.5,126.5),(-17.5,123.0),(-17.0,122.0),
    (-17.0,123.5),(-16.5,123.5),(-15.5,124.5),(-15.5,128.0),
    (-14.5,128.5),(-14.0,129.5),(-13.5,130.5),
];
// New Zealand
const NZ: &[(f32,f32)] = &[
    (-37.0,175.5),(-37.5,175.0),(-38.5,178.0),(-39.5,176.5),
    (-41.0,174.5),(-43.5,172.5),(-45.5,170.5),(-46.5,168.0),
    (-45.0,169.0),(-44.5,171.0),(-43.0,173.0),(-42.5,173.5),
    (-41.5,174.0),(-37.5,175.5),(-37.0,175.5),
];

const MAP_FALLBACK_OUTLINES: &[&[(f32, f32)]] = &[NA, GL, SA, EU, AF, ASIA_E, AUS, NZ];

// ── GeoJSON line parsing (F2) ──────────────────────────────────────

/// Parse LineString / MultiLineString features from a GeoJSON file, appending
/// each ring as a polyline of [lon, lat] points. Robust to unexpected geometry
/// types (Polygon etc. are skipped). serde_json::Value-based to avoid a hard
/// failure on any single malformed feature.
fn parse_geojson_lines(path: &std::path::Path, out: &mut Vec<Vec<[f32; 2]>>) {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return,
    };
    let v: serde_json::Value = match serde_json::from_str(&text) {
        Ok(v) => v,
        Err(_) => return,
    };
    let features = match v.get("features").and_then(|f| f.as_array()) {
        Some(f) => f,
        None => return,
    };

    // Extract an array of [lon, lat] positions from a coordinate array.
    fn ring(coords: &serde_json::Value) -> Vec<[f32; 2]> {
        coords
            .as_array()
            .map(|pts| {
                pts.iter()
                    .filter_map(|p| {
                        let a = p.as_array()?;
                        let lon = a.first()?.as_f64()? as f32;
                        let lat = a.get(1)?.as_f64()? as f32;
                        Some([lon, lat])
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    for feature in features {
        let geom = match feature.get("geometry") {
            Some(g) => g,
            None => continue,
        };
        let gtype = geom.get("type").and_then(|t| t.as_str()).unwrap_or("");
        let coords = match geom.get("coordinates") {
            Some(c) => c,
            None => continue,
        };
        match gtype {
            "LineString" => {
                let r = ring(coords);
                if r.len() >= 2 { out.push(r); }
            }
            "MultiLineString" => {
                if let Some(subs) = coords.as_array() {
                    for sub in subs {
                        let r = ring(sub);
                        if r.len() >= 2 { out.push(r); }
                    }
                }
            }
            _ => {}
        }
    }
}

impl ThoughtSlayerApp {
    /// Visual-smoke-test hook used by `examples/visual_preview.rs`: select the
    /// starting view / bottom tab from a spec like `"monitor:log"`,
    /// `"dashboard"` or `"map"` (tabs: alerts, incidents, log, map, graph,
    /// timeline, devices). Unknown parts are ignored. Also skips the boot
    /// animation so a screenshot shows the requested screen immediately.
    #[doc(hidden)]
    pub fn preview_select(&mut self, spec: &str) {
        let mut parts = spec.split(':');
        match parts.next().unwrap_or("").trim() {
            "dashboard" => self.view = MainView::Dashboard,
            "monitor"   => self.view = MainView::Monitor,
            "map"       => self.view = MainView::Map,
            "guide"     => self.view = MainView::Guide,
            "actions"   => self.view = MainView::Actions,
            _ => {}
        }
        if let Some(tab) = parts.next() {
            if tab.trim() == "menu" && self.view == MainView::Map { self.preview_map_menu = true; }
            self.bottom_tab = match tab.trim() {
                "alerts" => BottomTab::Alerts, "incidents" => BottomTab::Incidents,
                "log" => BottomTab::Log, "map" => BottomTab::Map, "graph" => BottomTab::Graph,
                "timeline" => BottomTab::Timeline, "devices" => BottomTab::Devices,
                "policy" => BottomTab::Policy,
                "exposure" => BottomTab::Exposure,
                _ => self.bottom_tab,
            };
            // guide:<entry id> — open the Field Guide at that entry.
            if self.view == MainView::Guide { self.guide.open(tab.trim()); }
        }
        // monitor:<tab>:expand — open the first settled public connection's
        // detail (evidence ledger) once one exists; the harness can't double-click.
        let third = parts.next().map(str::trim);
        if third == Some("expand") { self.table.preview_expand = true; }
        // monitor:<tab>:unfold — open every program group once.
        if third == Some("unfold") { self.table.preview_unfold = true; }
        // monitor:<tab>:menu — show a program header's hover card + menu.
        if third == Some("menu") { self.table.preview_menu = true; }
        if third == Some("case") { self.preview_case = true; }
        // actions:confirm — open the first ask-first action (shows its blast radius).
        if self.view == MainView::Actions && spec.trim().ends_with(":confirm") { self.action_view.preview_confirm = true; }
        // …:clipper — the P3 banner with a sample swap (the harness must never
        // touch the real clipboard; the sample addresses are public test vectors).
        if spec.split(':').any(|p| p.trim() == "clipper") {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            self.clip_banners.push(ClipBanner {
                kind: "Bitcoin", from: Some("bc1qw5\u{2026}f3t4".into()), to: "bc1qar\u{2026}5mdq".into(),
                original: Some("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4".into()), writer_pid: 999_999,
                name: "updater32.exe".into(), path: r"C:\Users\you\AppData\Roaming\svc\updater32.exe".into(),
                publisher: String::new(), shown_at: now, note: None,
            });
        }
        // …:capture — the P4 status-bar chips with sample users (the harness
        // never turns on a real microphone or camera).
        if spec.split(':').any(|p| p.trim() == "capture") {
            use crate::core::capture_watch::{Capability, InUse};
            self.preview_capture = vec![
                InUse { cap: Capability::Microphone, app: r"C:\Users\you\AppData\Local\Discord\app-1.0.9230\Discord.exe".into(), packaged: false, since: 0.0 },
                InUse { cap: Capability::Camera, app: "Microsoft.WindowsCamera_8wekyb3d8bbwe".into(), packaged: true, since: 0.0 },
            ];
        }
        // …:probation — a sample new-program window, already 10 minutes old, so
        // the real tick turns it into a card (preview data only).
        if spec.split(':').any(|p| p.trim() == "probation") {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            self.probation.open(crate::core::probation::Probation {
                name: "tool.exe".into(), path: r"C:\Users\you\Downloads\tool.exe".into(), publisher: String::new(), signed: false,
                download: "downloaded from files.example 2 min before it started".into(),
                started: now - crate::core::probation::WINDOW_SECS, pids: Default::default(),
                dests: [("203.0.113.9".to_string(), crate::core::probation::Dest { host: "api.example.com".into(),
                    org: "Example Hosting".into(), kind: "hosting".into(), country: "NL".into(), ports: [443].into_iter().collect() })]
                    .into_iter().collect(),
                sent: 1_250_000, received: 48_000, children: ["cmd.exe".to_string()].into_iter().collect(), detections: Vec::new(),
            });
        }
        // actions:freeze — start a harmless ping (the harness's own child) and
        // freeze it like a user would: the ring, the timeline and "if you do
        // nothing" all come from real state.
        if spec.split(':').any(|p| p.trim() == "freeze") {
            if let Ok(child) = crate::utils::proc::quiet_command("ping").args(["-n", "900", "127.0.0.1"]).spawn() {
                self.preview_freeze = Some((child.id(), false));
            }
        }
        // actions:check — IS MY COMPUTER OK? (U1) once connections settle.
        if spec.split(':').any(|p| p.trim() == "check") { self.preview_check = true; }
        // actions:rdns-off — switch hostname lookups off mid-session (proof run).
        if spec.split(':').any(|p| p.trim() == "rdns-off") { self.preview_rdns_off = true; }
        // monitor:exposure:door — the close-door confirmation for File and
        // Printer Sharing, and device discovery shown as closed on public
        // networks. Display data only: no firewall rule is touched.
        // …:learned — sample door evidence (the preview's own data copy): File
        // and Printer Sharing used by two home devices, RPC unused for 3 days,
        // and device discovery shown as turned off. …:off — the turn-off
        // confirmation for File and Printer Sharing. Nothing on this PC changes.
        if spec.split(':').any(|p| p.trim() == "learned") {
            use crate::core::door_usage::NetKind;
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            for i in 0..72 {
                let t = now - 3.0 * 86_400.0 + i as f64 * 3_600.0;
                self.door_usage.observe_open("smb", t, 3_600.0);
                self.door_usage.observe_open("rpc", t, 3_600.0);
            }
            self.door_usage.observe_use("smb", "192.168.1.20", NetKind::Private, now - 7_200.0);
            self.door_usage.observe_use("smb", "192.168.1.31", NetKind::Private, now - 5_400.0);
            self.action_history.record(now - 3_600.0, "Turn off device discovery (SSDP, UPnP, Function Discovery publishing)",
                "preview sample", true,
                Some(UndoOp::RestoreFeature { label: "device discovery (SSDP, UPnP, Function Discovery publishing)".into(), priors: Vec::new() }));
        }
        if spec.split(':').any(|p| p.trim() == "off") {
            use crate::core::door_fix::Target;
            let target = Target::for_door(true, 445);
            if let Some(feature) = crate::core::feature_switch::for_door(&target, "", &[]) {
                self.door_confirm = Some(Action::TurnOffFeature { target, feature });
            }
        }
        // …:storm — ask for a new frame every frame (what a 1 kHz mouse over the
        // window does), to measure the frame cap.
        if spec.split(':').any(|p| p.trim() == "storm") { self.preview_storm = true; }
        // actions:tools — the TOOLS tab (threat lists, GeoIP database, tuning).
        if self.view == MainView::Actions && spec.split(':').any(|p| p.trim() == "tools") { self.action_view.show_tools_tab(); }
        // …:tall — a tall bottom panel (the harness can't drag the divider).
        if spec.split(':').any(|p| p.trim() == "tall") { self.bottom_panel_h = 620.0; }
        // (…:closed — the closed sample only, no confirmation.)
        if spec.split(':').any(|p| p.trim() == "door" || p.trim() == "closed") {
            use crate::core::door_fix::{Scope, Target};
            if spec.split(':').any(|p| p.trim() == "door") {
                self.door_confirm = Some(Action::CloseDoor { target: Target::for_door(true, 445), scope: Scope::Public });
            }
            self.blocked_rules = vec!["ThoughtSlayer_close_discovery_tcp_public".into(), "ThoughtSlayer_close_discovery_udp_public".into()];
            self.blocked_rules_tick = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        }
        // map:…:doors / :trails / :focus=<program> — the U5 / U6 / U7 map layers.
        for p in spec.split(':').map(str::trim) {
            if p == "doors" { self.map_show_exposure = true; }
            if p == "trails" { self.map_show_trails = true; }
            if p == "pick" { self.preview_map_pick = true; }
            if let Some(f) = p.strip_prefix("focus=") { self.set_map_focus(Some(f.to_string())); }
            // :bare — only the new layers (arcs, mesh, recent off); :fit — the whole world.
            if p == "bare" { self.map_show_arcs = false; self.map_show_mesh = false; self.map_show_recent = false; }
            if p == "fit" { self.map_needs_home_center = false; self.map_zoom = 0.0; self.map_center = egui::Vec2::ZERO; }
            // :zoom=<n> — centred on HOME at that zoom.
            if let Some(z) = p.strip_prefix("zoom=").and_then(|z| z.parse::<f32>().ok()) {
                self.map_needs_home_center = false;
                self.map_zoom = z;
                self.map_center = egui::vec2(self.home_lon, self.home_lat);
            }
        }
        // …:remote — the P1 banner with a sample session (the harness can't,
        // and must never, start a real remote-control session).
        if spec.split(':').any(|p| p.trim() == "remote-started") { self.preview_remote_started = true; }
        if spec.split(':').any(|p| p.trim() == "remote" || p.trim() == "remote-started") {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            self.remote_banners.push(RemoteBanner {
                tool: "anydesk", label: "AnyDesk", name: "AnyDesk.exe".into(),
                path: r"C:\Users\you\Downloads\AnyDesk.exe".into(), publisher: "AnyDesk Software GmbH".into(),
                evidence: rc::Evidence::Stream(rc::Stream { avg_tx_bps: 62_000, active_secs: 20, tx: 1_240_000, rx: 90_000 }),
                live: true, since: now - 40.0, shown_at: now, reason: "its first session on this computer (preview sample)".into(), note: None,
            });
        }
        self.boot.force_done();
    }

    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::apply_crt_theme(&cc.egui_ctx);
        // Background workers wake the UI when they have news (idle = no frames).
        crate::utils::wake::install(&cc.egui_ctx);

        // Data directory next to the executable.
        // During development the binary lives under target/debug/ or target/release/, so
        // walk up the directory tree (up to 6 levels) looking for a data/ folder that
        // already contains blocklists or friends.json.  In production the data/ folder
        // will be alongside the exe and will be found on the first iteration.
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|p| p.to_path_buf()))
            .unwrap_or_else(|| PathBuf::from("."));
        let data_dir = exe_dir.ancestors()
            .take(6)
            .map(|a| a.join("data"))
            .find(|d| {
                d.join("blocklists").is_dir() || d.join("friends.json").is_file()
            })
            .unwrap_or_else(|| exe_dir.join("data"));
        let _ = std::fs::create_dir_all(&data_dir);
        let (home_lat, home_lon, home_source) = Self::load_home_location(&data_dir);

        // Initialize core engines
        let blocklist_dir = data_dir.join("blocklists");
        let threat_intel = Box::new(ThreatIntel::new(&blocklist_dir));

        // Blocklist auto-refresh (F3) — strictly opt-in via data/auto_update.json
        // so the air-gap default (no network) is preserved.
        let auto_update_pending = Self::check_blocklist_staleness(&data_dir, &threat_intel);
        let policy_path = data_dir.join("process_policies.json");
        let process_policy = Box::new(ProcessPolicyEngine::new(&policy_path));
        let policy_enforce_count = process_policy.enforce_count();
        let hp_config_path = data_dir.join("honeypot_config.json");
        let honeypot = Box::new(HoneypotDetector::new(&hp_config_path));

        let mut tracker = ConnectionTracker::new(&data_dir);
        tracker.threat_intel = Some(threat_intel);
        tracker.process_policy = Some(process_policy);
        tracker.honeypot = Some(honeypot);

        let geo = GeoLocator::new(&data_dir);
        let resolver = ProcessResolver::new();
        let firewall = FirewallManager::new();

        // Load persisted connection log and stats; fall back to empty on first run.
        let session_path = data_dir.join("thoughtslayer_state.json");
        let (conn_log, loaded_total_seen, loaded_proc_timeline,
             saved_map_zoom, saved_map_pan_x, saved_map_pan_y, (saved_grouping, saved_folds)) =
            Self::load_session_state(&session_path);
        let mut table = ConnectionTable::new();
        if let Some(g) = saved_grouping { table.grouping = g; }
        table.group_state = saved_folds;
        let sniffer = Sniffer::new();

        let mut alerts = AlertPanel::new();
        alerts.push("ThoughtSlayer initialized", AlertTag::Info);
        if geo.has_database() {
            alerts.push("GeoIP database loaded", AlertTag::Info);
        } else {
            alerts.push("No GeoIP database yet \u{2014} get the free one in ACTIONS \u{2192} TOOLS, or put a MaxMind-format .mmdb in data/", AlertTag::Warn);
        }
        // Hostname (reverse-DNS) lookups: the user's saved choice.
        let (rdns_on, rdns_note) = crate::core::dns::load_enabled(&data_dir);
        if let Some(n) = rdns_note { alerts.push(n, AlertTag::Warn); }
        if !rdns_on { alerts.push("Hostname lookups are off \u{2014} no names are asked of your DNS server (ACTIONS \u{2192} TOOLS)", AlertTag::Info); }

        // Surface the resolved HOME anchor + its source so a wrong/estimated
        // location is immediately visible and diagnosable (not silently off).
        let home_from_config = home_source.ends_with("home_location.json");
        alerts.push(
            format!("HOME anchor {:.4}, {:.4} \u{2014} {}", home_lat, home_lon, home_source),
            if home_from_config { AlertTag::Info } else { AlertTag::Warn },
        );

        // Elevation check — firewall block, TCP kick, and full process resolution
        // all require Administrator rights. Warn loudly if we somehow launched
        // unelevated so the operator knows those actions will fail.
        let is_elevated = process_is_elevated();
        if is_elevated {
            alerts.push("Running elevated \u{2014} firewall + kick enabled", AlertTag::Info);
        } else {
            alerts.push(
                "NOT ELEVATED \u{2014} firewall block, kick, and full process resolution are disabled. Restart as Administrator.",
                AlertTag::Warn,
            );
        }

        let boot_stats = BootStats {
            friend_count:      tracker.friend_count(),
            foe_count:         tracker.foe_count(),
            blocklist_entries: tracker.blocklist_entries(),
            blocklist_lists:   tracker.blocklist_list_count(),
            db_record_count:   conn_log.len(),
        };

        // ── System tray ────────────────────────────────────────────
        #[cfg(target_os = "windows")]
        let (tray_icon, tray_quit_id, tray_show_id) = Self::build_tray();

        let lateral_detector = LateralMovementDetector::new();
        let rule_engine = RuleEngine::new(&data_dir);
        let port_baseline = PortBaselineDetector::new(&data_dir);
        let behavior = BehaviorAnalyzer::new(&data_dir);

        // Active deception — opt-in; armed immediately if the config enables it.
        let mut deception = DeceptionEngine::new(&data_dir.join("deception_config.json"));
        for m in deception.take_canary_log() {
            alerts.push(m, AlertTag::Info);
        }
        if deception.is_enabled() {
            let bound = deception.bound_ports().len();
            let requested = deception.requested_count();
            alerts.push(
                format!("DECEPTION armed \u{2014} {}/{} honeyport(s) listening: {:?}",
                    bound, requested, deception.bound_ports()),
                AlertTag::Info,
            );
            if bound < requested {
                alerts.push(
                    "Some decoy ports were already in use and were skipped (see DECOY count)",
                    AlertTag::Warn,
                );
            }
        }
        let signals = SignalLog::new(1000);
        let correlation = CorrelationEngine::new();

        // SOAR-lite playbooks (safe defaults: all dry-run; kill playbook disabled).
        let playbook = PlaybookEngine::new(&data_dir);
        alerts.push(
            format!("SOAR {} \u{2014} {}/{} playbook(s) enabled (dry-run until you edit playbooks.json)",
                if playbook.is_armed() { "armed" } else { "DISARMED" },
                playbook.enabled_count(), playbook.playbook_count()),
            AlertTag::Info,
        );
        if policy_enforce_count > 0 {
            alerts.push(
                format!("Zero-Trust egress ENFORCE on {} process policy(ies) \u{2014} external connections \
                         outside each allowlist are auto-blocked (kick + firewall)", policy_enforce_count),
                AlertTag::Warn,
            );
        }

        // Offline IOC feeds (binary hashes / domains / ASNs) from data/iocs/.
        let ioc = IocStore::new(&data_dir.join("iocs"));
        if ioc.total() > 0 {
            let (h, d, a, j) = ioc.counts();
            alerts.push(
                format!("IOC store: {} hashes, {} domains, {} ASNs, {} JA3 from {} file(s)",
                    h, d, a, j, ioc.file_count()),
                AlertTag::Info,
            );
        }
        let exe_hash_cache: HashMap<String, Option<String>> = HashMap::new();
        let mut ledger = SignerLedger::new(&data_dir);
        ledger.prune(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64());
        let netpath = NetPathJudge::new(&data_dir);
        let data_dir_for_firsts = data_dir.clone();
        let mut freezer = Freezer::new(&data_dir);
        freezer.reconcile(ProcessResolver::process_start_unix);
        let mut identity = IdentityLedger::new(&data_dir);
        identity.prune(SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64());

        // LAN asset inventory — passive ARP/NDP roster, loaded from data/lan_devices.json.
        let lan = LanMonitor::new(&data_dir);
        if lan.len() > 0 {
            alerts.push(format!("LAN inventory: {} known device(s) loaded", lan.len()), AlertTag::Info);
        }

        // ETW kernel network telemetry (100% local — subscribing opens no
        // network connection). Degrades gracefully if the session can't
        // start (older Windows, missing privilege): the rest of the app is
        // unaffected, just without per-flow byte counts / forward DNS.
        let etw = EtwMonitor::new();
        alerts.push(
            if etw.is_available() {
                "ETW kernel telemetry active \u{2014} per-flow byte counts + forward DNS enabled".to_string()
            } else {
                "ETW kernel telemetry unavailable \u{2014} continuing with poll-only monitoring".to_string()
            },
            if etw.is_available() { AlertTag::Info } else { AlertTag::Warn },
        );
        let etw_pending_bytes: HashMap<ConnectionKey, (u64, u64)> = HashMap::new();
        // Kernel-File sensor (P2/P7): its own session, so file volume never
        // costs network events. Needs Administrator; says why when it can't.
        let file_mon = FileMonitor::new();
        if !file_mon.is_available() {
            alerts.push(format!("File sensor off \u{2014} {} (browser-password theft can't be seen)",
                file_mon.error().unwrap_or("unavailable")), AlertTag::Info);
        }
        let dns_exfil = DnsExfilDetector::new();
        let dns_prov = DnsProvenance::new(&data_dir);
        let exfil = ExfilDetector::new(&data_dir);
        let action_history = History::new(&data_dir);

        // Opt-in kernel driver load: only if a signed ts_wfp.sys sits beside the
        // exe (shipping/copying that file IS the opt-in). Silent no-op otherwise,
        // preserving the air-gapped single-exe default.
        let kernel_load = driver_service::ensure_loaded();
        let kernel_loaded_by_us = matches!(kernel_load, LoadOutcome::Loaded);
        if !matches!(kernel_load, LoadOutcome::NotPresent) {
            alerts.push(
                kernel_load.banner(),
                if kernel_load.is_running() { AlertTag::Info } else { AlertTag::Warn },
            );
        }

        // WFP kernel callout link (WFP_KERNEL_PLAN.md). Optional — no-op if the
        // driver isn't loaded, so the app runs its existing poll+RST path
        // unchanged. Default posture is Observe (stealth): capture kernel-
        // granular connect intelligence WITHOUT blocking, since blocking is the
        // act that reveals the monitor. Enforce is an explicit later opt-in.
        let kernel = KernelLink::new();
        // Posture comes from data/kernel_mode.json (Observe/stealth default; a
        // template is written on first run). A typo can never arm enforcement.
        let (kernel_mode, kernel_timeout_ms) = driver_service::load_kernel_config(&data_dir);
        if kernel.is_available() {
            kernel.set_mode(kernel_mode, kernel_timeout_ms);
            alerts.push(
                format!(
                    "WFP kernel link active \u{2014} inline connect telemetry ({} mode)",
                    kernel_mode.config_name()
                ),
                AlertTag::Info,
            );
        } else {
            alerts.push(
                "WFP kernel driver not loaded \u{2014} using poll + RST enforcement".to_string(),
                AlertTag::Warn,
            );
        }

        let filter_presets = Self::load_filter_presets(&data_dir);

        Self {
            sniffer,
            tracker,
            geo,
            resolver,
            firewall,
            conn_log,
            records: Vec::new(),
            record_map: HashMap::new(),
            title_bar: PhosphorTitleBar::new(),
            table,
            alerts,
            boot: BootAnimation::new(boot_stats),
            signal: SignalMeter::new(8),
            bottom_tab: BottomTab::Alerts,
            view: MainView::Dashboard,
            #[cfg(target_os = "windows")]
            tray_icon,
            #[cfg(target_os = "windows")]
            tray_quit_id,
            #[cfg(target_os = "windows")]
            tray_show_id,
            window_hidden: false,
            quitting: false,
            shutdown_saved: false,
            is_elevated,
            toasts: Vec::new(),
            conn_history: HashMap::new(),
            conn_tick_counts: HashMap::new(),
            last_sparkline_tick: 0.0,
            blocklist_rx: None,
            inspect_target: None,
            inspect_anchor: None,
            inspect_reposition: false,
            map_menu: None,
            guide: FieldGuideView::new(),
            guide_return: None,
            action_view: ActionCenterView::new(),
            action_history,
            dismissals: Dismissals::default(),
            ac_cache: None,
            preview_map_menu: false,
            preview_map_pick: false,
            preview_case: false,
            preview_remote_started: false,
            preview_check: false,
            preview_rdns_off: false,
            preview_freeze: None,
            scan_detector: ScanDetector::new(),
            map_zoom: saved_map_zoom.unwrap_or(1.0),
            map_center: egui::Vec2::new(
                saved_map_pan_x.unwrap_or(0.0),
                saved_map_pan_y.unwrap_or(0.0),
            ),
            map_show_arcs: true,
            map_show_mesh: true,
            map_show_recent: true,
            map_show_exposure: false,
            map_show_trails: false,
            map_trails: Default::default(),
            map_focus: None,
            map_focus_rates: crate::utils::rate::RateWindow::new(2.0),
            map_nodes: Vec::new(),
            map_nodes_at: 0.0,
            map_rates: crate::utils::rate::RateWindow::new(2.0),
            home_lat,
            home_lon,
            map_needs_home_center: saved_map_zoom.is_none() || saved_map_pan_x.is_none(),
            world_map: world_map::WorldMap::new(),
            graph: GraphLayout::new(),
            graph_group_country: false,
            graph_drag: None,
            graph_focus: None,
            graph_color_heat: false,
            graph_seen: HashMap::new(),
            graph_rates: crate::utils::rate::RateWindow::new(2.0),
            toast_next_id: 0,
            total_seen: loaded_total_seen,
            frame_count: 0,
            last_state_save: 0.0,
            last_session_save: 0.0,
            session_start: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs_f64(),
            conn_rate_window: VecDeque::new(),
            rate_history:     VecDeque::new(),
            last_rate_sample: 0.0,
            proc_timeline:    loaded_proc_timeline,
            confirm_clear: false,
            bottom_panel_h: 220.0,
            log_search: String::new(),
            dash_row_nat: [0.0; 3],
            dash_nat_total: 0.0,
            last_tray_tip: 0.0,
            records_gen: 0,
            graph_model: None,
            last_signal_decay: 0.0,
            last_resolver_prune: 0.0,
            data_dir,
            lateral_detector,
            rule_engine,
            port_baseline,
            behavior,
            deception,
            signals,
            correlation,
            playbook,
            ioc,
            exe_hash_cache,
            fw_worker: FirewallWorker::spawn(),
            fw_blocked: HashMap::new(),
            blocked_rules_started: 0.0,
            blocked_rules_again: false,
            fw_clear_all_confirm: false,
            zt_confirm: None,
            file_intel: FileIntelWorker::spawn(),
            sig_waiters: HashMap::new(),
            sign_meta: HashMap::new(),
            ledger,
            swap_confirm: HashMap::new(),
            identity,
            motw_cache: HashMap::new(),
            download_checked: std::collections::HashSet::new(),
            flagged_pids: HashMap::new(),
            flagged_names: HashMap::new(),
            last_evidence_tick: 0.0,
            netpath_watch: NetPathWatcher::spawn(),
            netpath,
            freezer,
            webservice: WebServiceWatch::new(),
            loopback_watch: LoopbackSentinel::new(),
            firsts: FirstsLog::new(&data_dir_for_firsts),
            tuning: Tuning::new(&data_dir_for_firsts),
            services: crate::core::services::ServiceWatcher::new(),
            sideload: crate::core::sideload::SideloadWorker::new(),
            lolbin_pending: Vec::new(),
            remote_meter: rc::SessionMeter::new(),
            remote_sessions: rc::RemoteSessions::new(&data_dir_for_firsts),
            remote_pids: HashMap::new(),
            remote_direct: HashMap::new(),
            remote_episodes: HashMap::new(),
            remote_banners: Vec::new(),
            remote_scan_gen: u64::MAX,
            last_remote_tick: 0.0,
            listeners: Vec::new(),
            listener_procs: HashMap::new(),
            exposure_cache: None,
            exposure_show_local: false,
            door_confirm: None,
            door_note: None,
            fw_state: Default::default(),
            fw_state_at: 0.0,
            fw_state_rx: None,
            quit_prompt: false,
            quit_confirmed: false,
            elevate_note: None,
            impact_cache: None,
            pending_elevate: false,
            lan,
            etw,
            etw_pending_bytes,
            file_mon,
            device_map: crate::core::secrets_watch::load_device_map(),
            device_map_at: 0.0,
            secrets: crate::core::secrets_watch::SecretsWatch::new(),
            last_check: crate::core::safety_check::LastCheckStore::new(&data_dir_for_firsts),
            case_rate: None,
            clip_watch: crate::core::clipboard_guard::ClipboardWatch::spawn(),
            clip_guard: crate::core::clipboard_guard::ClipGuard::new(),
            clip_banners: Vec::new(),
            capture: crate::core::capture_watch::CaptureWatch::spawn(),
            capture_now: Vec::new(),
            capture_meter: crate::core::capture_watch::UploadMeter::new(),
            capture_pids: std::collections::HashSet::new(),
            capture_gen: u64::MAX,
            capture_reported: std::collections::HashSet::new(),
            last_capture_tick: 0.0,
            preview_capture: Vec::new(),
            persist_watch: crate::core::persistence::PersistWatch::spawn(),
            persist_base: crate::core::persistence::Baseline::new(&data_dir_for_firsts),
            persist_pending: Vec::new(),
            persist_found: Vec::new(),
            removable: crate::core::removable::RemovableWatch::new(),
            staging: crate::core::staging::StagingRing::new(),
            probation: crate::core::probation::ProbationBook::new(&data_dir_for_firsts),
            door_usage: crate::core::door_usage::DoorUsage::new(&data_dir_for_firsts),
            door_watch_at: 0.0,
            feature_worker: crate::core::feature_switch::FeatureWorker::spawn(),
            geo_updater: crate::core::geo_update::GeoUpdater::new(),
            window_state_saved: String::new(),
            frame_cap: crate::utils::frame_cap::FrameCap::new(),
            preview_storm: false,
            last_probation_tick: 0.0,
            last_persist_tick: 0.0,
            dns_exfil,
            dns_prov,
            dga: DgaDetector::new(),
            exfil,
            kernel,
            kernel_mode,
            kernel_loaded_by_us,
            filter_presets,
            preset_save_dialog: None,
            blocked_rules: Vec::new(),
            blocked_rules_tick: 0.0,
            blocked_rules_rx: None,
            alert_events: Vec::new(),
            auto_update_pending,
            dns: DnsResolver::new(rdns_on),
            dns_cache: HashMap::new(),
            geo_lines: None,
            geo_lines_rx: None,
            geo_lines10: None,
            geo_lines10_rx: None,
        }
    }

    // ── Blocklist auto-refresh (F3) ────────────────────────────────

    /// Returns true if auto-update is opted-in (data/auto_update.json with
    /// enabled:true) AND the oldest blocklist exceeds the configured age.
    fn check_blocklist_staleness(
        data_dir: &std::path::Path,
        threat_intel: &ThreatIntel,
    ) -> bool {
        let cfg_path = data_dir.join("auto_update.json");
        let cfg: AutoUpdateCfg = match std::fs::read_to_string(&cfg_path) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(c) => c,
                Err(_) => return false,
            },
            Err(_) => return false, // no file → stay offline
        };
        if !cfg.enabled { return false; }
        match threat_intel.oldest_file_age_days() {
            Some(age) => age > cfg.check_days,
            None => true, // opted-in but no lists present → fetch them
        }
    }

    // ── Background workers: file verification + firewall ──────────

    /// Signing verdict for `path` from the resolver cache, or queue it on the
    /// FileIntelWorker and return a provisional "signed" (third value = pending)
    /// so nothing is flagged unsigned/masquerade before the real answer. The
    /// SHA-256 is computed in the same job when IOC hash feeds are loaded.
    fn signing_or_queue(&mut self, path: &str) -> (bool, String, bool) {
        if path.is_empty() {
            return (false, String::new(), false);
        }
        if let Some((signed, signer)) = self.resolver.cached_signing(path) {
            if !self.signature_stale(path) {
                return (signed, signer, false);
            }
            // The file changed since it was verified (an update — or a swap):
            // the cached verdict and hash describe the old bytes. Re-verify.
            self.exe_hash_cache.remove(path);
        }
        // SHA-256 is needed by IOC hash feeds and by the signer ledger.
        let want_hash = self.wants_hashes() && !self.exe_hash_cache.contains_key(path);
        self.file_intel.request(path, want_hash);
        (true, String::new(), true)
    }

    /// Whether first-seen binaries should be hashed at all.
    fn wants_hashes(&self) -> bool {
        self.ioc.hash_count() > 0 || self.ledger.is_enabled()
    }

    /// True if `path` no longer matches the size/mtime it had when verified.
    /// The resolver caches a verdict per path for the whole session, so
    /// without this a binary replaced while we run would keep the old
    /// verdict. One metadata query per path at most every 30 s.
    fn signature_stale(&mut self, path: &str) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let Some((meta, checked)) = self.sign_meta.get_mut(path) else { return false };
        if now - *checked < 30.0 { return false; }
        *checked = now;
        // Unreadable now (deleted, locked): keep the verdict we have.
        crate::core::file_intel::file_meta(path).map_or(false, |m| m != *meta)
    }

    /// Apply finished background verifications: cache them, update every live
    /// record running that binary, and run the checks that were deferred —
    /// masquerade (unsigned must-be-signed system binary) and IOC hash — with
    /// the same alert / signal / playbook handling as the inline path.
    fn drain_file_intel(&mut self) {
        let _span = crate::utils::perf::span("drain_file_intel"); // TS_PERF=1 only
        let verdicts = self.file_intel.drain();
        if verdicts.is_empty() { return; }
        self.records_gen = self.records_gen.wrapping_add(1);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        for v in verdicts {
            self.resolver.store_signing(&v.path, v.signed, v.signer.clone());
            if let Some(m) = v.meta {
                self.sign_meta.insert(v.path.clone(), (m, now));
            }
            if v.hashed {
                self.exe_hash_cache.insert(v.path.clone(), v.sha256.clone());
            }
            if self.motw_cache.len() > 20_000 { self.motw_cache.clear(); }
            self.motw_cache.insert(v.path.clone(), (v.motw.clone(), v.created));
            // Signer continuity: compare with what this path held before.
            // A file too big / unreadable to hash has no sha256 and is skipped.
            if let Some(h) = v.sha256.as_deref().filter(|_| v.hashed) {
                // The second opinion on a lost signature has arrived.
                if self.swap_confirm.get(&v.path).map_or(false, |p| p.requested) {
                    if let Some(p) = self.swap_confirm.remove(&v.path) {
                        if p.sha.eq_ignore_ascii_case(h) && !v.signed {
                            self.alert_binary_swap(&v.path, &p.old_signer, "", true, p.severity, &p.old_sha, h, now);
                        }
                        // Signed this time (a transient failure), or the file
                        // changed again (the ledger judges that change below).
                    }
                }
                match self.ledger.observe(&v.path, h, v.signed, &v.signer, now) {
                    LedgerVerdict::Swapped { old_signer, now_unsigned: true, severity, old_sha256, new_sha256, .. }
                        if !old_signer.is_empty() =>
                    {
                        if self.swap_confirm.len() < 256 {
                            self.swap_confirm.insert(v.path.clone(), PendingSwap {
                                sha: new_sha256, old_signer, old_sha: old_sha256, severity,
                                due: now + SWAP_CONFIRM_SECS, requested: false,
                            });
                        } else {
                            self.alert_binary_swap(&v.path, &old_signer, "", true, severity, &old_sha256, &new_sha256, now);
                        }
                    }
                    LedgerVerdict::Swapped { old_signer, new_signer, now_unsigned, severity, old_sha256, new_sha256 } => {
                        self.alert_binary_swap(&v.path, &old_signer, &new_signer, now_unsigned, severity,
                            &old_sha256, &new_sha256, now);
                    }
                    _ => {}
                }
            } else if !v.hashed && self.swap_confirm.get(&v.path).map_or(false, |p| p.requested) {
                // Our re-verification was folded into a signature-only job.
                self.file_intel.request(&v.path, true);
            }
            // Live rows running this binary get the real signature now.
            for r in self.records.iter_mut().filter(|r| r.process_path == v.path) {
                r.signed = v.signed;
                r.signer = v.signer.clone();
                r.sig_pending = false;
            }
            // Identity (C3): judge the program against its usual self, and
            // settle name-based trust that was waiting for this verdict.
            self.observe_identity(&v.path, v.signed, &v.signer, now);
            // Web-service lookups (D5) that waited for this program's signature.
            let fresh = self.fresh_download(&v.path, now);
            for f in self.webservice.on_verdict(&v.path, v.signed, fresh, now) {
                let (pid, name) = self.records.iter().find(|r| r.process_path == v.path)
                    .map(|r| (r.pid, r.process_name.clone()))
                    .unwrap_or_else(|| (0, identity::exe_name(&v.path)));
                self.raise_webservice(f, pid, &name, now);
            }
            // Download provenance (D1): this program's first public outbound
            // connection — from a waiter (it may already have closed) or a live row.
            let dl_target = self.sig_waiters.get(&v.path)
                .and_then(|ws| ws.iter().find(|w| !w.inbound && w.key.protocol != "UDP"
                    && !w.key.remote_addr.is_empty() && !crate::utils::net::is_local_ip(&w.key.remote_addr))
                    .map(|w| (w.pid, w.name.clone(), w.key.remote_addr.clone(), w.key.remote_port)))
                .or_else(|| self.records.iter().find(|r| r.process_path == v.path && !r.inbound
                    && r.key.protocol != "UDP" && !r.key.remote_addr.is_empty()
                    && !crate::utils::net::is_local_ip(&r.key.remote_addr))
                    .map(|r| (r.pid, r.process_name.clone(), r.key.remote_addr.clone(), r.key.remote_port)));
            if let Some((pid, name, ip, port)) = dl_target {
                self.check_download(&v.path, v.signed, pid, &name, &ip, port, now);
                self.check_removable(&v.path, v.signed, pid, &name, &ip, port, now);
            }
            let rows: Vec<usize> = self.records.iter().enumerate()
                .filter(|(_, r)| r.process_path == v.path).map(|(i, _)| i).collect();
            for i in rows { self.assess_record(i, now); }
            // D6: signed programs in user folders that are already online.
            let online: Vec<u32> = self.records.iter()
                .filter(|r| r.process_path == v.path && r.key.protocol != "UDP" && !r.key.remote_addr.is_empty()
                    && !crate::utils::net::is_local_ip(&r.key.remote_addr))
                .map(|r| r.pid).collect();
            for pid in online { self.maybe_scan_sideload(pid, &v.path, v.signed, false); }
            // Deferred checks, evaluated once per binary.
            let masquerade = |this: &Self, w: &SigWaiter| -> Option<String> {
                if v.signed { return None; }
                this.tracker.check_process_integrity(&w.name, false, &w.chain)
                    .filter(|c| c.reason.contains("masquerade"))
                    .map(|c| c.reason)
            };
            let ioc_hit = v.sha256.as_ref()
                .filter(|h| self.ioc.hash_hit(h))
                .map(|h| format!("ioc: binary sha256 {}\u{2026}", &h[..h.len().min(16)]));
            // Waiters are only resolved once BOTH answers they need exist: keep
            // them if this job was signature-only but a hash is still wanted.
            let still_needs_hash = !v.hashed && self.wants_hashes()
                && !self.exe_hash_cache.contains_key(&v.path);
            let waiters = if still_needs_hash {
                self.file_intel.request(&v.path, true);
                Vec::new()
            } else {
                self.sig_waiters.remove(&v.path).unwrap_or_default()
            };
            let mut alerted = 0usize;
            let total = waiters.iter().filter(|w| w.upgradable).count();
            for w in waiters.into_iter().filter(|w| w.upgradable) {
                let (reason, kind, sev) = match (masquerade(self, &w), &ioc_hit) {
                    (Some(r), _) => (r, SignalKind::Masquerade, 85u8),
                    (None, Some(r)) => (r.clone(), SignalKind::IocHashHit, 95u8),
                    (None, None) => continue,
                };
                let ip = w.key.remote_addr.clone();
                if let Some(&i) = self.record_map.get(&w.key) {
                    if let Some(r) = self.records.get_mut(i) {
                        r.classification = Classification::Foe;
                        if kind == SignalKind::IocHashHit { r.intel_hit = true; }
                    }
                }
                // Keep history consistent with the verdict (LOG tab + map).
                self.conn_log.reclassify_latest(&w.key, Classification::Foe);
                let detail = match kind {
                    SignalKind::Masquerade => format!("INTEGRITY: {}", reason),
                    _ => format!("IOC: {} \u{2014} {}", w.name, reason),
                };
                self.record_signal(SecuritySignal::new(now, w.pid, w.name.clone(), Some(ip.clone()), kind, sev, detail));
                // One alert per connection like the inline path, capped so a
                // burst of queued connections for one binary can't flood.
                if alerted < 8 {
                    let msg = format!("{} \u{2192} {}:{} ({})", w.name, ip, w.key.remote_port, reason);
                    self.push_threat_alert(now, msg.clone(), AlertTag::Foe);
                    if alerted == 0 {
                        sound::play_foe_alert();
                        self.push_toast(format!("\u{26A0} FOE: {}", msg), theme::COLOR_FOE, now);
                    }
                } else if alerted == 8 {
                    self.push_threat_alert(now,
                        format!("\u{2026} {} more connection(s) from {} share this verdict",
                            total.saturating_sub(8), w.name), AlertTag::Foe);
                }
                alerted += 1;
            }
            if alerted > 0 {
                #[cfg(target_os = "windows")]
                self.update_tray_tooltip();
            }
        }
    }

    /// Raise a BINARY-SWAP: the executable at a path we know was replaced by
    /// bytes that lost its signature or changed publisher. Names both signers
    /// and both hashes so a vendor certificate change is easy to recognise.
    #[allow(clippy::too_many_arguments)]
    fn alert_binary_swap(&mut self, path: &str, old_signer: &str, new_signer: &str,
                         now_unsigned: bool, severity: u8, old_sha: &str, new_sha: &str, now: f64) {
        let (pid, name) = self.records.iter()
            .find(|r| r.process_path.eq_ignore_ascii_case(path))
            .map(|r| (r.pid, r.process_name.clone()))
            .unwrap_or_else(|| (0, path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()));
        let before = if old_signer.is_empty() { "unsigned".to_string() } else { format!("signed by '{}'", old_signer) };
        let after = if now_unsigned { "now UNSIGNED".to_string() } else { format!("now signed by '{}'", new_signer) };
        let short = |h: &str| h.chars().take(12).collect::<String>();
        let detail = if old_signer.is_empty() && now_unsigned {
            format!("BINARY-SWAP: {} in a protected folder was replaced by different unsigned code ({}) \u{2014} sha256 {}\u{2026} \u{2192} {}\u{2026}",
                name, path, short(old_sha), short(new_sha))
        } else {
            format!("BINARY-SWAP: {} was replaced at {} \u{2014} {} before, {} (sha256 {}\u{2026} \u{2192} {}\u{2026})",
                name, path, before, after, short(old_sha), short(new_sha))
        };
        self.emit_signal(SecuritySignal::new(now, pid, name.clone(), None, SignalKind::BinarySwap, severity, detail));
        self.push_toast(format!("\u{26A0} BINARY SWAPPED: {} \u{2014} {}", name, after), theme::COLOR_FOE, now);
        if severity >= 80 { sound::play_foe_alert(); }
    }

    /// Re-verify lost signatures once they are due; if no second answer ever
    /// comes back, alert on the first verdict rather than stay silent.
    fn tick_swap_confirmations(&mut self, now: f64) {
        if self.swap_confirm.is_empty() { return; }
        for (path, p) in self.swap_confirm.iter_mut() {
            if !p.requested && now >= p.due {
                p.requested = true;
                self.file_intel.request(path, true);
            }
        }
        let stale: Vec<String> = self.swap_confirm.iter()
            .filter(|(_, p)| now - p.due >= SWAP_CONFIRM_GIVE_UP_SECS)
            .map(|(k, _)| k.clone())
            .collect();
        for path in stale {
            if let Some(p) = self.swap_confirm.remove(&path) {
                self.alert_binary_swap(&path, &p.old_signer, "", true, p.severity, &p.old_sha, &p.sha, now);
            }
        }
    }

    /// Queue a firewall block unless it is already in place or pending.
    /// `program` = Some(exe path) makes it a per-app outbound block (Zero-Trust);
    /// None = machine-wide in + out. Returns false when nothing was queued.
    fn queue_block(&mut self, ip: &str, program: Option<&str>, origin: FwOrigin) -> bool {
        let key = match program {
            Some(p) => format!("{}|{}", ip, p.to_lowercase()),
            None => ip.to_string(),
        };
        // A machine-wide block already covers every app.
        if self.fw_blocked.contains_key(&key) || self.fw_blocked.contains_key(ip) { return false; }
        match program {
            Some(p) => self.fw_worker.submit_for_program(ip, p, origin),
            None => self.fw_worker.submit(FwOp::Block, ip, origin),
        }
    }

    /// Apply finished firewall jobs: record state, mark rows, refresh the rule
    /// viewer, and raise the same alerts the synchronous code used to.
    fn drain_firewall(&mut self) {
        let outcomes = self.fw_worker.drain();
        self.apply_fw_outcomes(outcomes);
        self.drain_features();
        self.poll_geo_update();
    }

    /// Results of turning a door's feature off / back on. A successful
    /// turn-off is recorded in HISTORY here, with the exact prior settings the
    /// worker read as its undo.
    fn drain_features(&mut self) {
        use crate::core::feature_switch::Job;
        let outcomes = self.feature_worker.drain();
        if outcomes.is_empty() { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        for o in outcomes {
            let msg = match &o.job {
                Job::TurnOff { feature, .. } => {
                    let what = format!("Turn off {}", feature.label);
                    let undo = o.ok.then(|| UndoOp::RestoreFeature { label: feature.label.clone(), priors: o.priors.clone() });
                    self.action_history.record(now, what.clone(), o.msg.clone(), o.ok, undo);
                    self.action_history.save_if_dirty();
                    self.action_view.note = Some((format!("{} \u{2014} {}", what, o.msg), o.ok));
                    if o.ok { format!("\u{1F50C} {} \u{2014} undo in ACTIONS \u{2192} HISTORY or EXPOSURE", o.msg) }
                    else { format!("\u{1F50C} Couldn't turn off {}: {}", feature.label, o.msg) }
                }
                Job::Restore { label, .. } => {
                    if o.ok { format!("\u{1F50C} {} is back as it was", label) }
                    else { format!("\u{1F50C} Couldn't put {} back: {}", label, o.msg) }
                }
            };
            self.alerts.push(msg.clone(), if o.ok { AlertTag::Info } else { AlertTag::Warn });
            self.door_note = Some((msg, o.ok, now));
        }
    }

    /// On quit: give queued blocks (SOAR / tripwire / policy) a few seconds to
    /// land, and record their outcomes (alerts, SOAR audit log) as usual.
    fn finish_firewall_jobs(&mut self) {
        let outcomes = self.fw_worker.flush(std::time::Duration::from_secs(3));
        self.apply_fw_outcomes(outcomes);
    }

    fn apply_fw_outcomes(&mut self, outcomes: Vec<crate::core::firewall::FwOutcome>) {
        if outcomes.is_empty() { return; }
        self.records_gen = self.records_gen.wrapping_add(1);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        for o in outcomes {
            let ip = o.job.ip.clone();
            match o.job.op {
                FwOp::ClearAll => {
                    if o.ok {
                        self.fw_blocked.clear();
                        for r in &mut self.records { r.blocked = false; }
                    }
                }
                FwOp::Block if o.ok => {
                    self.fw_blocked.insert(o.job.target_key(), now);
                    // Per-app blocks only mark that app's rows.
                    let prog = o.job.program.as_ref().map(|p| p.to_lowercase());
                    for r in &mut self.records {
                        if r.key.remote_addr == ip
                            && prog.as_ref().map_or(true, |p| r.process_path.to_lowercase() == *p)
                        {
                            r.blocked = true;
                        }
                    }
                }
                FwOp::Unblock => {
                    // Forget it even if netsh reported failure — "no rules match"
                    // (rule already deleted elsewhere) must not leave the IP
                    // marked blocked, which would suppress future auto-blocks.
                    // Unblock removes machine-wide AND per-app rules for the IP.
                    let per_app = format!("{}|", ip);
                    self.fw_blocked.retain(|k, _| k != &ip && !k.starts_with(&per_app));
                    if o.ok {
                        for r in &mut self.records { if r.key.remote_addr == ip { r.blocked = false; } }
                    }
                }
                _ => {}
            }
            let tag_ok = |ok: bool, t: AlertTag| if ok { t } else { AlertTag::Warn };
            match (o.job.op, &o.job.origin) {
                (FwOp::ClearAll, _) => {
                    self.alerts.push(format!("Firewall cleanup: {}", o.msg),
                        if o.ok { AlertTag::Info } else { AlertTag::Warn });
                }
                (FwOp::Jail, _) => {
                    if let Some(p) = &o.job.program { self.freezer.set_jailed(p, o.ok); }
                    self.alerts.push(format!("\u{2744} Network jail: {}", o.msg), tag_ok(o.ok, AlertTag::Info));
                }
                (FwOp::Unjail, _) => {
                    if let Some(p) = &o.job.program { if o.ok { self.freezer.set_jailed(p, false); } }
                    self.alerts.push(format!("\u{2744} Network jail lifted: {}", o.msg), tag_ok(o.ok, AlertTag::Info));
                }
                (FwOp::Unblock, _) => {
                    self.alerts.push(format!("Unblock {}: {}", ip, o.msg), tag_ok(o.ok, AlertTag::Info));
                }
                (FwOp::Block, FwOrigin::Manual) | (FwOp::Block, FwOrigin::RuleViewer) => {
                    self.alerts.push(format!("Block {}: {}", ip, o.msg), tag_ok(o.ok, AlertTag::Info));
                }
                (FwOp::Block, FwOrigin::KickAndBlock { kick_ok, kick_msg }) => {
                    self.alerts.push(format!("Kick+Block {}: Kick: {} | Block: {}", ip, kick_msg, o.msg),
                        tag_ok(o.ok && *kick_ok, AlertTag::Info));
                }
                (FwOp::Block, FwOrigin::Soar { playbook }) => {
                    let pb = playbook.clone();
                    self.push_threat_alert(now,
                        format!("\u{1F916} [{}] SOAR blocked {} \u{2014} {}", pb, ip, o.msg), tag_ok(o.ok, AlertTag::Foe));
                    self.soar_audit(&format!("BLOCK ip={} playbook={} result=\"{}\"", ip, pb, o.msg));
                }
                (FwOp::Block, FwOrigin::Tripwire) => {
                    self.push_threat_alert(now,
                        format!("\u{1F6AB} AUTO-BLOCK (tripwire): {} \u{2014} {}", ip, o.msg), tag_ok(o.ok, AlertTag::Foe));
                }
                (FwOp::Block, FwOrigin::Policy { zero_trust, kick_msg }) => {
                    let label = if *zero_trust { "ZERO-TRUST BLOCK" } else { "AUTO-BLOCK (policy)" };
                    self.push_threat_alert(now,
                        format!("\u{1F6AB} {}: {} \u{2014} Kick: {} | Block: {}", label, ip, kick_msg, o.msg),
                        tag_ok(o.ok, AlertTag::Foe));
                }
                (FwOp::CloseDoor | FwOp::OpenDoor, _) => {
                    let close = o.job.op == FwOp::CloseDoor;
                    let what = o.job.door.as_ref()
                        .map_or("the door".to_string(), |d| format!("{} {}", d.target.name, d.scope.label()));
                    let msg = match (close, o.ok) {
                        (true, true) => format!("\u{1F6E1} Closed {} \u{2014} firewall block rule added (undo in ACTIONS \u{2192} HISTORY)", what),
                        (false, true) => format!("\u{1F6E1} Reopened {} \u{2014} ThoughtSlayer's block rule removed", what),
                        (true, false) => format!("\u{1F6E1} Couldn't close {}: {}", what, o.msg),
                        (false, false) => format!("\u{1F6E1} Couldn't reopen {}: {}", what, o.msg),
                    };
                    self.alerts.push(msg.clone(), tag_ok(o.ok, AlertTag::Info));
                    self.door_note = Some((msg, o.ok, now));
                }
            }
            self.refresh_blocked_rules(now, true);
        }
    }

    // ── Firewall rule viewer (F6) ──────────────────────────────────

    /// Kick off a background refresh of the blocked-rule list if one isn't
    /// already in flight and enough time has elapsed.  netsh is slow, so the
    /// query runs off-thread and the result is drained next frame.
    fn refresh_blocked_rules(&mut self, now: f64, force: bool) {
        if self.blocked_rules_rx.is_some() {
            // Don't drop a forced refresh: the in-flight listing may predate the
            // change that asked for it. Re-run once it lands.
            if force { self.blocked_rules_again = true; }
            return;
        }
        if !force && now - self.blocked_rules_tick < 10.0 { return; }
        self.blocked_rules_tick = now;
        self.blocked_rules_started = SystemTime::now().duration_since(UNIX_EPOCH)
            .unwrap_or_default().as_secs_f64();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let fw = FirewallManager::new();
            let _ = tx.send(fw.list_rules());
        });
        self.blocked_rules_rx = Some(rx);
    }

    /// Drain a completed background rule-refresh, if any.
    fn drain_blocked_rules(&mut self) {
        if let Some(rx) = &self.blocked_rules_rx {
            if let Ok(rules) = rx.try_recv() {
                self.blocked_rules = rules;
                self.blocked_rules_rx = None;
                // Forget confirmed blocks whose rules are gone — but only those
                // confirmed BEFORE this listing started (a newer block may simply
                // not be in it yet).
                let live: std::collections::HashSet<String> = self.blocked_rules.iter()
                    .filter_map(|r| Self::rule_name_to_ip(r)).collect();
                let started = self.blocked_rules_started;
                let gone: Vec<String> = self.fw_blocked.iter()
                    .filter(|(key, &at)| {
                        let ip = key.split('|').next().unwrap_or(key);
                        at < started && !live.contains(ip)
                    })
                    .map(|(key, _)| key.clone()).collect();
                if !gone.is_empty() {
                    for key in &gone {
                        self.fw_blocked.remove(key);
                        let ip = key.split('|').next().unwrap_or(key).to_string();
                        if !self.fw_blocked.keys().any(|k| k.split('|').next() == Some(ip.as_str())) {
                            for r in &mut self.records { if r.key.remote_addr == ip { r.blocked = false; } }
                        }
                    }
                    self.records_gen = self.records_gen.wrapping_add(1);
                }
                if self.blocked_rules_again {
                    self.blocked_rules_again = false;
                    let now = SystemTime::now().duration_since(UNIX_EPOCH)
                        .unwrap_or_default().as_secs_f64();
                    self.refresh_blocked_rules(now, true);
                }
            }
        }
    }

    /// Extract the IP from a "ThoughtSlayer_block_<ip>_<dir>" rule name.
    fn rule_name_to_ip(rule: &str) -> Option<String> {
        crate::core::firewall::parse_rule_name(rule).map(|(ip, _)| ip)
    }

    // ── Filter presets (F9) ────────────────────────────────────────

    fn load_filter_presets(data_dir: &std::path::Path) -> Vec<FilterPreset> {
        let path = data_dir.join("filters.json");
        match std::fs::read_to_string(&path) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => Vec::new(),
        }
    }

    fn save_filter_presets(&self) {
        let path = self.data_dir.join("filters.json");
        if let Ok(json) = serde_json::to_string_pretty(&self.filter_presets) {
            let _ = crate::utils::fsx::write_atomic(&path, json);
        }
    }

    /// Resolve the HOME map anchor and report where it came from. Priority:
    ///   1. A valid `home_location.json` — the user's explicit, accurate choice.
    ///      Searched in the resolved data dir first, then every exe-relative
    ///      `data/` dir, so a value placed in any reasonable spot is honoured
    ///      even if `find_data_dir` picked a different folder. First valid wins.
    ///   2. An offline estimate from the OS timezone (longitude only), persisted
    ///      to `home_location.json` as an editable starting point.
    /// It never silently uses a fixed hardcoded location without saying so —
    /// the returned source string is surfaced as a startup alert.
    fn load_home_location(data_dir: &std::path::Path) -> (f32, f32, String) {
        // 1. Explicit config — search the resolved dir, then exe-relative dirs.
        let mut candidates: Vec<PathBuf> = vec![data_dir.to_path_buf()];
        if let Ok(exe) = std::env::current_exe() {
            for anc in exe.ancestors().take(6) {
                let d = anc.join("data");
                if !candidates.iter().any(|c| c == &d) {
                    candidates.push(d);
                }
            }
        }
        for dir in &candidates {
            let path = dir.join("home_location.json");
            if let Some((lat, lon)) = Self::read_home_file(&path) {
                return (lat, lon, path.display().to_string());
            }
        }

        // 2. No valid config anywhere — estimate from the OS timezone (offline)
        //    and write a template so the user has an editable starting point.
        let (lat, lon) = Self::estimate_home_from_timezone();
        Self::write_home_template(&data_dir.join("home_location.json"), lat, lon);
        (lat, lon, "OS timezone estimate — edit data/home_location.json for accuracy".to_string())
    }

    /// Read + validate a `home_location.json`. Returns None on any failure
    /// (missing, empty, malformed, or out-of-range) so the caller can move on.
    fn read_home_file(path: &std::path::Path) -> Option<(f32, f32)> {
        let text = std::fs::read_to_string(path).ok()?;
        #[derive(serde::Deserialize)]
        struct HomeCfg { latitude: f32, longitude: f32 }
        let cfg: HomeCfg = serde_json::from_str(&text).ok()?;
        if (-90.0..=90.0).contains(&cfg.latitude) && (-180.0..=180.0).contains(&cfg.longitude) {
            Some((cfg.latitude, cfg.longitude))
        } else {
            None
        }
    }

    /// Write a `home_location.json` template (best-effort; failures are ignored).
    fn write_home_template(path: &std::path::Path, lat: f32, lon: f32) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let json = format!(
            "{{\n    \"_comment\": \"Your location for the map HOME node. Set exact decimal degrees.\",\n    \"latitude\": {:.4},\n    \"longitude\": {:.4}\n}}\n",
            lat, lon,
        );
        let _ = std::fs::write(path, json);
    }

    /// Rough, fully-offline location estimate from the OS timezone. Longitude
    /// follows the zone's *standard* UTC offset (each hour ≈ 15°); latitude
    /// cannot be derived from a timezone, so a neutral northern mid-latitude is
    /// used. Accurate placement should come from `home_location.json`.
    fn estimate_home_from_timezone() -> (f32, f32) {
        #[cfg(windows)]
        {
            if let Some(std_bias_min) = os_standard_bias_minutes() {
                // UTC = local + bias  ⇒  offset_hours = -bias/60  ⇒  lon ≈ offset·15
                let lon = ((-(std_bias_min as f32)) / 60.0 * 15.0).clamp(-180.0, 180.0);
                return (39.0, lon);
            }
        }
        (39.8, -98.5) // last-resort: geographic centre of the contiguous US
    }

    // ── CSV export ─────────────────────────────────────────────────

    fn export_connections_csv(&mut self) {
        use std::fmt::Write as FmtWrite;

        // Same filter/search AND on-screen sort order as the live table.
        let rows: Vec<&ConnectionRecord> = self.table.display_order(&self.records)
            .into_iter().map(|i| &self.records[i]).collect();

        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let filename = format!("export_{}.csv", now_ts);
        let path = self.data_dir.join(&filename);

        let mut out = String::new();
        let _ = writeln!(out,
            "Timestamp,Process,PID,RemoteIP,RemotePort,LocalIP,LocalPort,State,Country,Org,Classification,Signed,Signer,LastSeen");
        // Each row is stamped with the connection's own first/last-seen time
        // (previously every row carried the export time).
        let fmt_ts = |t: f64| chrono::DateTime::from_timestamp(t as i64, 0)
            .map(|d| d.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string())
            .unwrap_or_default();
        for r in &rows {
            let csv_field = |s: &str| {
                if s.contains(',') || s.contains('"') || s.contains('\n') {
                    format!("\"{}\"", s.replace('"', "\"\""))
                } else {
                    s.to_string()
                }
            };
            let ts = fmt_ts(r.first_seen);
            let _ = writeln!(out,
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{}",
                csv_field(&ts),
                csv_field(&r.process_name),
                r.pid,
                csv_field(&r.key.remote_addr),
                r.key.remote_port,
                csv_field(&r.key.local_addr),
                r.key.local_port,
                csv_field(&r.state),
                csv_field(&r.geo.display()),
                csv_field(&r.geo.asn),
                csv_field(&r.classification.to_string()),
                r.signed,
                csv_field(&r.signer),
                csv_field(&fmt_ts(r.last_seen)),
            );
        }

        match std::fs::write(&path, &out) {
            Ok(_) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_secs_f64();
                self.push_toast(
                    format!("Exported {} rows → {}", rows.len(), filename),
                    egui::Color32::from_rgb(100, 200, 120), now,
                );
            }
            Err(e) => {
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default().as_secs_f64();
                self.push_toast(
                    format!("Export failed: {}", e),
                    egui::Color32::from_rgb(200, 80, 60), now,
                );
            }
        }
    }

    // ── Session state persistence ──────────────────────────────────

    /// Load session state (connection log + cumulative stats) from disk.
    /// Returns (conn_log, total_seen, proc_timeline, map_zoom, map_center_lon,
    /// map_center_lat, (monitor grouping, fold choices)).
    /// On any failure the log is empty and the counters/map state are zeroed.
    #[allow(clippy::type_complexity)]
    fn load_session_state(
        path: &std::path::Path,
    ) -> (ConnectionLog, u64, HashMap<String, (f64, f64)>, Option<f32>, Option<f32>, Option<f32>,
          (Option<bool>, HashMap<String, bool>)) {
        let log = ConnectionLog::load(path).unwrap_or_else(ConnectionLog::new);

        let meta_path = path.with_extension("meta.json");
        if let Ok(data) = std::fs::read_to_string(&meta_path) {
            if let Ok(s) = serde_json::from_str::<SessionMeta>(&data) {
                let table = (s.monitor_grouping, s.monitor_folds);
                // Only restore the view if it was saved in the lon/lat format;
                // an old pixel-pan file falls back to centering on HOME.
                return match (s.map_center_lon, s.map_center_lat) {
                    (Some(lon), Some(lat)) => (log, s.total_seen, s.proc_timeline, s.map_zoom, Some(lon), Some(lat), table),
                    _ => (log, s.total_seen, s.proc_timeline, None, None, None, table),
                };
            }
        }
        (log, 0, HashMap::new(), None, None, None, (None, HashMap::new()))
    }

    /// Save session state to disk.  Called every 30 s and on exit.
    fn save_session_state(&self) {
        let _span = crate::utils::perf::span("save_session_state"); // TS_PERF=1 only
        let log_path  = self.data_dir.join("thoughtslayer_state.json");
        let meta_path = log_path.with_extension("meta.json");

        self.conn_log.save(&log_path);

        let meta = SessionMeta {
            total_seen:    self.total_seen,
            proc_timeline: self.proc_timeline.clone(),
            map_zoom:      Some(self.map_zoom),
            map_pan_x:     None,
            map_pan_y:     None,
            map_center_lon: Some(self.map_center.x),
            map_center_lat: Some(self.map_center.y),
            monitor_grouping: Some(self.table.grouping),
            monitor_folds: self.table.group_state.clone(),
        };
        if let Ok(json) = serde_json::to_string(&meta) {
            crate::utils::fsx::write_atomic_later(&meta_path, json.into_bytes());
        }
    }

    /// Persist everything that should survive shutdown.  Idempotent: runs its
    /// body at most once per process (guarded by `shutdown_saved`), so it is
    /// safe to call from both the close-request path and `on_exit`.
    fn shutdown_save(&mut self) {
        if self.shutdown_saved {
            return;
        }
        self.shutdown_saved = true;
        self.save_session_state();
        self.save_filter_presets();
        self.port_baseline.flush();
        self.behavior.flush();
        self.dns_prov.flush();
        self.ledger.flush();
        self.identity.flush();
        self.freezer.flush();
        self.netpath.save_if_dirty();
        self.firsts.save_if_dirty();
        self.tuning.save_if_dirty();
        self.remote_sessions.save_if_dirty();
        self.probation.save_if_dirty();
        self.door_usage.save_if_dirty();
        self.exfil.flush();
        self.action_history.flush();
        // Everything handed to the background writer is on disk before exit.
        crate::utils::fsx::flush_writes(std::time::Duration::from_secs(5));
    }

    /// Confirm a real quit and terminate the process immediately.
    ///
    /// We deliberately do NOT rely on eframe's `on_exit` for the actual exit:
    /// on Windows the `tray-icon` crate keeps a hidden message window alive, and
    /// winit's event loop will not terminate while that window exists — so after
    /// the main window "closes" the process can linger headless. That is the
    /// exact bug users hit closing from the title-bar X or the tray "Quit" item.
    /// Calling `std::process::exit` here guarantees termination from every quit
    /// path regardless of the event-loop's state.
    ///
    /// All critical state is persisted synchronously before we exit; the
    /// blocklist downloader writes via a separate `powershell` child process, so
    /// exiting cannot truncate an in-flight download. `process::exit` skips Drop
    /// impls, which is fine — the OS reclaims the sniffer thread and GPU context
    /// on teardown, and we drop the tray icon explicitly first so no ghost icon
    /// lingers in the notification area.
    fn perform_quit(&mut self, ctx: &egui::Context) -> ! {
        self.quitting = true;

        // Persist geometry only while the window is actually on-screen; a hidden
        // (minimized-to-tray) window can report a bogus (0,0) outer rect.
        if !self.window_hidden {
            self.save_window_state(ctx);
        }
        // Let queued firewall blocks finish (≤3 s) so a SOAR / tripwire / policy
        // block issued just before quitting is still applied and audited.
        self.finish_firewall_jobs();
        // Persist all session state synchronously before exit (idempotent).
        self.shutdown_save();
        // Stop the sniffer background thread so the process can exit cleanly.
        self.sniffer.stop();
        // Stop the ETW kernel sessions explicitly (process::exit skips Drop).
        self.etw.shutdown();
        self.file_mon.shutdown();
        // Destroy the tray icon so Windows releases the notification-area slot
        // (otherwise a ghost icon lingers until hovered).
        #[cfg(target_os = "windows")]
        {
            self.tray_icon.take();
        }
        // Stop + unload the WFP kernel driver if THIS session loaded it, so no
        // kernel filters linger after exit (WFP_KERNEL_PLAN.md §10.5). An
        // already-running / persistent driver is left untouched. `process::exit`
        // skips Drop, so this must run explicitly here.
        if self.kernel_loaded_by_us {
            driver_service::unload();
        }
        // Force-exit — guarantees termination from every quit path regardless of
        // the event loop's state (the tray-icon message window can otherwise keep
        // winit's loop alive after the window closes).
        std::process::exit(0);
    }

    fn show_dashboard_tab(&mut self, ui: &mut egui::Ui) {
        let _span = crate::utils::perf::span("show_dashboard_tab"); // TS_PERF=1 only
        use std::cell::Cell;

        // ── Snapshot ───────────────────────────────────────────────
        let active = self.records.iter()
            .filter(|r| r.key.protocol != "UDP" && r.state != "CLOSED" && r.state != "TIME_WAIT")
            .count();
        let udp = self.records.iter()
            .filter(|r| r.key.protocol == "UDP" && r.state != "CLOSED").count();
        let foe = self.records.iter().filter(|r| r.classification == Classification::Foe).count();
        let total = self.total_seen;
        let records_n = self.records.len();

        let inc_n = self.correlation.len();
        let inc_ms = self.correlation.multistage_count();
        let top = self.correlation.ranked().first().map(|i| (
            i.severity_label(), i.process.clone(), i.score(),
            i.distinct_techniques().join(" \u{2192} ")));
        // Only alerts raised by detections count toward risk (see threat_count).
        let alerts_n = self.alerts.threat_count();
        let signals_n = self.signals.total();

        let decoy_on = self.deception.is_enabled();
        let decoy_ports = self.deception.bound_ports().len();
        let soar_on = self.playbook.is_armed();
        let soar_en = self.playbook.enabled_count();
        let soar_total = self.playbook.playbook_count();
        let zt_enforce = self.tracker.process_policy.as_ref()
            .map(|p| p.enforce_count()).unwrap_or(0);
        // Canary names (watched whenever they exist) + opt-in decoy files.
        let canary_n = self.deception.canary_names().len();
        let canary_files = self.deception.canary_files_on();
        // Lookups are only visible through DNS-Client ETW — no green light without it.
        let canary_watched = self.etw.is_available();
        let canary_tip = if canary_n == 0 {
            "No canary names yet \u{2014} arm DECEPTION to create them.".to_string()
        } else {
            let mut t = String::new();
            if !canary_watched {
                t.push_str("NOT WATCHED: DNS telemetry (ETW) is unavailable \u{2014} run as Administrator \
                            so canary lookups can be seen.\n\n");
            }
            t.push_str("Canary hostnames \u{2014} any lookup of one is a tripwire:\n");
            for n in self.deception.canary_names() { t.push_str(&format!("  {}\n", n)); }
            let planted = self.deception.canary_planted();
            if canary_files && !planted.is_empty() {
                t.push_str("Decoy files naming them:\n");
                for f in planted { t.push_str(&format!("  {}\n", f.path)); }
            } else if canary_files {
                t.push_str("Decoy files: on, none planted yet (arm DECEPTION)");
            } else {
                t.push_str("Decoy files: off \u{2014} set \"canary_files\": true in data/deception_config.json \
                            and re-arm to plant them in Documents\\IT, or copy a name into your own decoys.");
            }
            t
        };

        let (ioc_h, ioc_d, ioc_a, _ioc_j) = self.ioc.counts();
        let friends = self.tracker.friend_count();
        let foes_db = self.tracker.foe_count();
        let blocklist = self.tracker.blocklist_entries();
        let updating = self.blocklist_rx.is_some();

        let elevated = self.is_elevated;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let uptime = (now - self.session_start).max(0.0);

        // Coverage (G2): what ThoughtSlayer can actually see right now. A green
        // light is only as good as its sensors — Truth before Calm.
        // (name, state 0 off / 1 partial / 2 on, value, hover)
        let intel_age = self.tracker.threat_intel.as_deref().and_then(|t| t.oldest_file_age_days());
        let etw_on = self.etw.is_available();
        let dns_on = self.dns_prov.is_active(now);
        let np_mode = self.netpath_watch.mode();
        let sensors: Vec<(&'static str, u8, String, String)> = vec![
            ("ADMIN", if elevated { 2 } else { 0 },
             if elevated { "on".into() } else { "off".into() },
             if elevated { "Running as Administrator: blocking, cutting connections, network jails and every program's name all work.".into() }
             else { "Not Administrator: blocking, cutting connections and network jails are off, and some programs can't be named. Use RESTART AS ADMINISTRATOR in the banner.".into() }),
            ("ETW", if etw_on { 2 } else { 0 },
             if etw_on { "on".into() } else { "off".into() },
             if etw_on { "Windows event tracing: bytes per connection and every name lookup, per program.".into() }
             else { "Windows event tracing is unavailable: DIRECT-IP, DGA, CANARY, EXFIL and DNS-EXFIL are off (needs Administrator or the Performance Log Users group).".into() }),
            ("DNS WATCH", if dns_on { 2 } else if etw_on { 1 } else { 0 },
             if dns_on { "on".into() } else if etw_on { "warming".into() } else { "off".into() },
             if dns_on { "Which program looked up which name is known \u{2014} connections by raw address stand out.".into() }
             else if etw_on { "Watching name lookups; judging starts after ~5 minutes of telemetry (lookups from before can't be known).".into() }
             else { "Needs ETW.".into() }),
            ("INTEL", if blocklist == 0 { 0 } else if intel_age.map_or(false, |d| d > 30.0) { 1 } else { 2 },
             if blocklist == 0 { "0 lists".into() } else { format!("{}", blocklist) },
             if blocklist == 0 { "No threat lists are loaded, so known-bad addresses can't be recognised. UPDATE LISTS downloads them (a plain download; nothing about you is sent).".into() }
             else { format!("{} known-bad addresses loaded{}.", blocklist, intel_age.map(|d| format!("; oldest list {:.0} days old", d)).unwrap_or_default()) }),
            ("ROADS-OUT", match np_mode { crate::core::netpath::WatchMode::Events => 2, crate::core::netpath::WatchMode::Polling => 1, _ => 0 },
             match np_mode { crate::core::netpath::WatchMode::Events => "live".into(), crate::core::netpath::WatchMode::Polling => "30 s".into(), _ => "off".into() },
             "Hosts file, proxy, DNS servers and the router's hardware address \u{2014} the settings that decide where all traffic goes.".into()),
            ("FILE WATCH", if self.file_mon.is_available() { 2 } else { 0 },
             if self.file_mon.is_available() { "on".into() } else { "off".into() },
             if self.file_mon.is_available() { "Watching which programs open your browsers' saved passwords, cookies and keys.".into() }
             else { format!("Browser-password theft can't be seen: {}.", self.file_mon.error().unwrap_or("the file sensor isn't running")) }),
            ("IDENTITY", if self.identity.len() > 0 { 2 } else { 1 },
             format!("{}", self.identity.len()),
             format!("{} programs known by publisher and folder \u{2014} a copied name can't borrow their trust.", self.identity.len())),
        ];
        let partial_view = !elevated || !etw_on || blocklist == 0;
        let uptime_str = format!("{:02}:{:02}:{:02}",
            (uptime / 3600.0) as u32, ((uptime % 3600.0) / 60.0) as u32, (uptime % 60.0) as u32);
        let rate = self.conn_rate_window.len() as f32 / 10.0;

        // Top talkers — live processes ranked by active-connection count.
        let mut talk: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for r in &self.records {
            if r.state != "CLOSED" && r.state != "TIME_WAIT" && !r.process_name.is_empty() {
                *talk.entry(r.process_name.as_str()).or_insert(0) += 1;
            }
        }
        let mut top_talkers: Vec<(String, usize)> =
            talk.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        top_talkers.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        top_talkers.truncate(5);
        let max_talk = top_talkers.first().map(|t| t.1).unwrap_or(1).max(1);

        // Recent security signals (newest first).
        let recent: Vec<(&'static str, String)> = self.signals.recent(7).iter()
            .map(|s| (s.kind.tag(), s.detail.clone())).collect();

        // NEW TODAY (G3), newest first.
        let new_today: Vec<(f64, FirstKind, String)> = self.firsts.today(now).into_iter()
            .map(|f| (f.ts, f.kind, f.text.clone())).collect();

        // Live connection-rate trend (per-second samples) for the hero sparkline.
        let rate_hist: Vec<f32> = self.rate_history.iter().copied().collect();
        let rate_peak = rate_hist.iter().copied().fold(0.0_f32, f32::max);

        // Classification mix across live records (for the composition bar).
        let cls_friend  = self.records.iter().filter(|r| r.classification == Classification::Friend).count();
        let cls_unknown = self.records.iter().filter(|r| r.classification == Classification::Unknown).count();
        let cls_foe     = foe; // already computed above
        // UNKNOWN split by the evidence ledger (C2): explained (ROUTINE),
        // not explained (worth a glance), and endpoints with no remote peer.
        let cls_routine = self.records.iter()
            .filter(|r| r.classification == Classification::Unknown && r.evidence.routine).count();
        let cls_unexpl  = self.records.iter()
            .filter(|r| crate::ui::connection_table::attention_rank(r) == 1).count();
        let cls_unident = self.records.iter()
            .filter(|r| r.classification == Classification::Unknown
                && crate::ui::connection_table::attention_rank(r) == 2).count();
        let cls_endpts  = cls_unknown.saturating_sub(cls_routine + cls_unexpl + cls_unident);

        // Top origin countries by connection count.
        let mut ccount: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for r in &self.records {
            let name = if !r.geo.country_name.trim().is_empty() { r.geo.country_name.as_str() }
                       else { r.geo.country_code.as_str() };
            if name.trim().is_empty() { continue; }
            *ccount.entry(name).or_insert(0) += 1;
        }
        let mut countries: Vec<(String, usize)> =
            ccount.into_iter().map(|(k, v)| (k.to_string(), v)).collect();
        countries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        countries.truncate(6);
        let max_cc = countries.first().map(|c| c.1).unwrap_or(1).max(1);

        // ── Deferred actions ───────────────────────────────────────
        let act_decoy = Cell::new(false);
        let act_soar = Cell::new(false);
        let act_reload = Cell::new(false);
        let act_update = Cell::new(false);
        let go_incidents = Cell::new(false);
        let act_check = Cell::new(false);

        let c_dim = theme::COLOR_TEXT_DIM;
        let c_txt = theme::COLOR_TEXT;
        let c_green = egui::Color32::from_rgb(120, 210, 140);
        let c_foe = theme::COLOR_FOE;
        let c_amber = egui::Color32::from_rgb(255, 200, 90);

        let c_udp  = egui::Color32::from_rgb(120, 170, 200);
        let c_gold = theme::COLOR_GOLD_BRIGHT;
        let c_teal = egui::Color32::from_rgb(90, 175, 200);

        // Overall posture verdict, shared by the hero band and THREATS accent.
        // ("ELEVATED RISK", not "ELEVATED": the SYSTEM card also shows process
        // privilege as ELEVATED / NOT ELEVATED, and the two read as the same thing.)
        let (verdict_txt, verdict_col) =
            if cls_foe > 0 || inc_ms > 0 { ("\u{25C9} THREAT ACTIVE", c_foe) }
            else if inc_n > 0 || alerts_n > 0 { ("\u{25B2} ELEVATED RISK", c_amber) }
            else { ("\u{25CF} SECURE", c_green) };

        // Row sizing from last frame's measurements (see `dash_card`): each row
        // gets its tallest card's natural height, and any spare window height is
        // split between the insight and composition rows so the hub fills the
        // window instead of leaving a void (or clipping under the status bar).
        let [nat_kpi, nat_ins, nat_cmp] = self.dash_row_nat;
        let avail_h = ui.available_height();
        let extra = if self.dash_nat_total > 0.0 { (avail_h - self.dash_nat_total - 4.0).max(0.0) } else { 0.0 };
        let (kpi_min, ins_min, cmp_min) = (nat_kpi, nat_ins + extra * 0.55, nat_cmp + extra * 0.45);
        let mut meas = [0.0_f32; 3];
        let mut content_h = 0.0_f32;

        egui::ScrollArea::vertical()
            .id_source("dashboard_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let top_y = ui.cursor().top();
                let gap = 12.0;
                ui.spacing_mut().item_spacing = egui::vec2(gap, gap);
                ui.add_space(2.0);

                // ── Hero band: posture verdict + live traffic sparkline ──
                let hero_w = (ui.available_width() - 24.0).max(120.0);
                // U1: the same question, answered in full (ACTIONS → CHECK) —
                // asked right beside the status it deepens.
                let header = |ui: &mut egui::Ui| {
                    ui.add_space(10.0);
                    if ui.add(egui::Button::new(egui::RichText::new("IS MY COMPUTER OK?").monospace().strong()
                            .size(theme::FS_XS).color(theme::HAZARD_DARK))
                        .fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 15.0)))
                        .on_hover_text("One answer and five plain lines: threats, what ThoughtSlayer can see, what changed since your last check, open doors, and remote control.")
                        .clicked()
                    {
                        act_check.set(true);
                    }
                };
                let _ = dash_card_ext(ui, hero_w, 76.0, verdict_col, "SYSTEM STATUS", header, |ui| {
                    let (rect, hero) = ui.allocate_exact_size(
                        egui::vec2(ui.available_width(), 70.0), egui::Sense::hover());
                    // (Its posture tooltip is attached below, after the sensor
                    // chips — and never over them, so a chip's own tooltip
                    // isn't covered by this one.)
                    // The verdict glides to its new colour when posture changes
                    // (one-shot animation: repaints only while it moves).
                    let vcol = {
                        let t = ui.ctx().animate_value_with_time(egui::Id::new("posture_rgb_r"), verdict_col.r() as f32, 0.6);
                        let g = ui.ctx().animate_value_with_time(egui::Id::new("posture_rgb_g"), verdict_col.g() as f32, 0.6);
                        let b = ui.ctx().animate_value_with_time(egui::Id::new("posture_rgb_b"), verdict_col.b() as f32, 0.6);
                        egui::Color32::from_rgb(t as u8, g as u8, b as u8)
                    };
                    let p = ui.painter();
                    let vg = p.layout_no_wrap(verdict_txt.to_string(), egui::FontId::monospace(theme::FS_HERO), vcol);
                    let vw = vg.size().x;
                    p.galley(egui::pos2(rect.left(), rect.top() + 5.0), vg, vcol);
                    // Truth: a green light only covers what the sensors can see.
                    if partial_view && verdict_txt.contains("SECURE") {
                        p.text(egui::pos2(rect.left() + vw + 10.0, rect.top() + 12.0), egui::Align2::LEFT_TOP,
                            "\u{00B7} PARTIAL VIEW", egui::FontId::monospace(theme::FS_MD), c_amber);
                    }
                    p.text(egui::pos2(rect.left() + 1.0, rect.top() + 32.0), egui::Align2::LEFT_TOP,
                        format!("{} active \u{2022} {} UDP \u{2022} {} foe \u{2022} {} incident(s) \u{2022} up {}",
                            active, udp, cls_foe, inc_n, uptime_str),
                        egui::FontId::monospace(9.5), c_dim);
                    // Sensor chips (G2): what the verdict can stand on. Every
                    // chip is always shown (Truth): when the row is short on
                    // room it takes width from the sparkline, then drops the
                    // values (they stay in each chip's hover text).
                    let chips_end: f32;
                    {
                        let mut x = rect.left();
                        let y = rect.top() + 50.0;
                        let font = egui::FontId::monospace(theme::FS_XS);
                        let room = (rect.right() - 180.0).max(rect.left() + 200.0);
                        let width_of = |compact: bool| sensors.iter().map(|(n, _, v, _)| {
                            let l = if compact { n.to_string() } else { format!("{} {}", n, v) };
                            p.layout_no_wrap(l, font.clone(), theme::COLOR_TEXT).size().x + 21.0
                        }).sum::<f32>();
                        let compact = rect.left() + width_of(false) > room;
                        for (name, state, value, tip) in &sensors {
                            let label = if compact { name.to_string() } else { format!("{} {}", name, value) };
                            let g = p.layout_no_wrap(label, font.clone(), theme::COLOR_TEXT);
                            let w = g.size().x + 16.0;
                            let chip = egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(w, 15.0));
                            // Each chip eases between off / partial / on when its sensor changes.
                            let t = ui.ctx().animate_value_with_time(egui::Id::new(("sensor", *name)), *state as f32 / 2.0, 0.4);
                            let lerp = |a: egui::Color32, b: egui::Color32, t: f32| egui::Color32::from_rgb(
                                (a.r() as f32 + (b.r() as f32 - a.r() as f32) * t) as u8,
                                (a.g() as f32 + (b.g() as f32 - a.g() as f32) * t) as u8,
                                (a.b() as f32 + (b.b() as f32 - a.b() as f32) * t) as u8);
                            let dot = if t < 0.5 { lerp(c_foe, c_amber, t * 2.0) } else { lerp(c_amber, c_green, (t - 0.5) * 2.0) };
                            p.rect_filled(chip, 3.0, egui::Color32::from_rgb(18, 17, 12));
                            p.rect_stroke(chip, 3.0, egui::Stroke::new(1.0_f32,
                                egui::Color32::from_rgba_unmultiplied(dot.r(), dot.g(), dot.b(), 90)));
                            p.circle_filled(egui::pos2(chip.left() + 6.0, chip.center().y), 2.5, dot);
                            let tc = if *state == 2 { theme::COLOR_TEXT } else { dot };
                            p.galley(egui::pos2(chip.left() + 11.0, chip.center().y - g.size().y / 2.0), g, tc);
                            ui.interact(chip, egui::Id::new(("sensor_tip", *name)), egui::Sense::hover())
                                .on_hover_text(if compact { format!("{}: {}. {}", name, value, tip) } else { tip.clone() });
                            x += w + 5.0;
                        }
                        chips_end = x;
                        // The posture tooltip everywhere in the hero except the
                        // chip row (gaps between chips included): one tooltip at
                        // a time, and the chip's is the one you asked for.
                        let chip_row = egui::Rect::from_min_max(egui::pos2(rect.left() - 2.0, y - 3.0),
                            egui::pos2(chips_end + 2.0, y + 18.0));
                        if !hero.hover_pos().map_or(false, |pt| chip_row.contains(pt)) {
                            hero.on_hover_text(guide_tip("posture"));
                        }
                    }
                    let p = ui.painter();
                    // Right side: live connection-rate sparkline (after the chips).
                    let sx0 = (rect.left() + rect.width() * 0.48).max(chips_end + 12.0).min(rect.right() - 160.0);
                    p.text(egui::pos2(sx0, rect.top()), egui::Align2::LEFT_TOP,
                        "LIVE CONNECTION RATE", egui::FontId::monospace(8.5), c_dim);
                    p.text(egui::pos2(rect.right(), rect.top()), egui::Align2::RIGHT_TOP,
                        format!("{:.1}/s \u{2022} peak {:.1}/s", rate, rate_peak),
                        egui::FontId::monospace(8.5), theme::P_PHOSPHOR);
                    let spark = egui::Rect::from_min_max(
                        egui::pos2(sx0, rect.top() + 15.0), egui::pos2(rect.right(), rect.bottom()));
                    if rate_hist.len() >= 2 {
                        dash_sparkline(p, spark, &rate_hist, theme::P_PHOSPHOR,
                            egui::Color32::from_rgba_unmultiplied(220, 190, 90, 38));
                    } else {
                        p.text(spark.center(), egui::Align2::CENTER_CENTER,
                            "collecting telemetry\u{2026}", egui::FontId::monospace(9.0), c_dim);
                    }
                });
                ui.add_space(gap);

                // ── KPI row: five stat cards ─────────────────────────────
                let w5 = dash_col_w(ui, 5, gap);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    // CONNECTIONS
                    meas[0] = meas[0].max(dash_card(ui, w5, kpi_min, theme::P_PHOSPHOR, "CONNECTIONS", |ui| {
                        dash_hero(ui, &active.to_string(), "ACTIVE TCP", theme::P_PHOSPHOR);
                        ui.add_space(3.0);
                        dash_stat(ui, "UDP endpoints", &udp.to_string(), c_udp).on_hover_text(guide_tip("tcp-udp"));
                        dash_stat(ui, "FOE", &foe.to_string(), if foe > 0 { c_foe } else { c_dim }).on_hover_text(guide_tip("foe"));
                        dash_stat(ui, "TOTAL seen", &total.to_string(), c_txt);
                    }));
                    // THREATS
                    meas[0] = meas[0].max(dash_card(ui, w5, kpi_min, verdict_col, "THREATS", |ui| {
                        let inc_col = if inc_ms > 0 { c_foe } else if inc_n > 0 { c_amber } else { c_green };
                        dash_hero(ui, &inc_n.to_string(), "INCIDENTS", inc_col);
                        ui.add_space(3.0);
                        dash_stat(ui, "Multi-stage", &inc_ms.to_string(), if inc_ms > 0 { c_foe } else { c_dim }).on_hover_text(guide_tip("multistage"));
                        dash_stat(ui, "Threat alerts", &alerts_n.to_string(), if alerts_n > 0 { c_amber } else { c_dim })
                            .on_hover_text("Alerts raised by a detection that are still in the ALERTS list. Status and setup notes don't count. Clear an alert once you've reviewed it.");
                        dash_stat(ui, "Signals", &signals_n.to_string(), c_txt).on_hover_text(guide_tip("signal"));
                    }));
                    // DEFENSES (interactive)
                    meas[0] = meas[0].max(dash_card(ui, w5, kpi_min, if decoy_on || soar_on { c_green } else { c_dim }, "DEFENSES", |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("DECEPTION").monospace().size(10.0).color(c_dim)).on_hover_text(guide_tip("deception"));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(egui::RichText::new(if decoy_on { "disarm" } else { "arm" }).size(9.0)).clicked() {
                                    act_decoy.set(true);
                                }
                                let (t, c) = if decoy_on { (format!("ON \u{00b7} {}", decoy_ports), c_green) } else { ("off".to_string(), c_dim) };
                                ui.label(egui::RichText::new(t).monospace().size(11.0).color(c).strong());
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("SOAR").monospace().size(10.0).color(c_dim)).on_hover_text(guide_tip("soar"));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui.small_button(egui::RichText::new(if soar_on { "disarm" } else { "arm" }).size(9.0)).clicked() {
                                    act_soar.set(true);
                                }
                                let (t, c) = if soar_on { (format!("ARMED \u{00b7} {}/{}", soar_en, soar_total), c_green) } else { ("off".to_string(), c_dim) };
                                ui.label(egui::RichText::new(t).monospace().size(11.0).color(c).strong());
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("CANARY").monospace().size(10.0).color(c_dim));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                let (t, c) = if canary_n == 0 {
                                    ("none".to_string(), c_dim)
                                } else if !canary_watched {
                                    (format!("{} names \u{00b7} unwatched", canary_n), c_amber)
                                } else {
                                    (format!("{} names \u{00b7} files {}", canary_n, if canary_files { "on" } else { "off" }), c_green)
                                };
                                ui.label(egui::RichText::new(t).monospace().size(11.0).color(c).strong());
                            });
                        }).response.on_hover_text(canary_tip.as_str());
                        dash_stat(ui, "Zero-Trust enforce", &zt_enforce.to_string(),
                            if zt_enforce > 0 { c_green } else { c_dim }).on_hover_text(guide_tip("zero-trust"));
                    }));
                    // INTEL & IOC (interactive)
                    meas[0] = meas[0].max(dash_card(ui, w5, kpi_min, c_udp, "INTEL & IOC", |ui| {
                        dash_stat(ui, "Blocklist IPs", &blocklist.to_string(), c_txt).on_hover_text(guide_tip("intel"));
                        dash_stat(ui, "IOC hashes", &ioc_h.to_string(), c_txt).on_hover_text(guide_tip("ioc"));
                        dash_stat(ui, "IOC dom / ASN", &format!("{} / {}", ioc_d, ioc_a), c_txt).on_hover_text(guide_tip("ioc"));
                        dash_stat(ui, "Friends / Foes", &format!("{} / {}", friends, foes_db), c_txt).on_hover_text(guide_tip("friends-list"));
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.small_button(egui::RichText::new("reload").size(9.0)).clicked() { act_reload.set(true); }
                            let ul = if updating { "updating\u{2026}" } else { "update lists" };
                            if ui.small_button(egui::RichText::new(ul).size(9.0)).clicked() { act_update.set(true); }
                        });
                    }));
                    // SYSTEM
                    meas[0] = meas[0].max(dash_card(ui, w5, kpi_min, if elevated { c_green } else { c_foe }, "SYSTEM", |ui| {
                        let (etxt, ecol) = if elevated { ("ELEVATED", c_green) } else { ("NOT ELEVATED", c_foe) };
                        dash_stat(ui, "Privileges", etxt, ecol).on_hover_text(guide_tip("elevated"));
                        dash_stat(ui, "Uptime", &uptime_str, c_txt);
                        dash_stat(ui, "Conn rate", &format!("{:.1}/s", rate), c_txt);
                        dash_stat(ui, "Live records", &records_n.to_string(), c_txt);
                    }));
                });
                ui.add_space(gap);

                // ── Insight row: top incident, talkers, recent signals ───
                let w3 = dash_col_w(ui, 3, gap);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    // TOP INCIDENT
                    meas[1] = meas[1].max(dash_card(ui, w3, ins_min, c_amber, "TOP INCIDENT", |ui| {
                        match &top {
                            Some((sev, proc, score, chain)) => {
                                let col = match *sev {
                                    "CRITICAL" => c_foe,
                                    "HIGH" => egui::Color32::from_rgb(255, 140, 60),
                                    "MEDIUM" => c_amber,
                                    _ => c_dim,
                                };
                                ui.label(egui::RichText::new(format!("[{}]  score {}", sev, score))
                                    .monospace().size(12.0).color(col).strong());
                                ui.label(egui::RichText::new(proc.as_str()).monospace().size(11.0).color(c_txt));
                                ui.add_space(3.0);
                                ui.label(egui::RichText::new(chain.as_str()).monospace().size(9.0).color(c_dim));
                                ui.add_space(4.0);
                                if ui.small_button(egui::RichText::new("view incidents \u{2192}")
                                    .size(9.0).color(theme::COLOR_GOLD_BRIGHT)).clicked() {
                                    go_incidents.set(true);
                                }
                            }
                            None => {
                                ui.add_space(6.0);
                                ui.label(egui::RichText::new("\u{2714} No correlated incidents")
                                    .monospace().size(11.0).color(c_green));
                                ui.label(egui::RichText::new("The environment is quiet.")
                                    .monospace().size(9.0).color(c_dim));
                            }
                        }
                    }));
                    // TOP TALKERS
                    meas[1] = meas[1].max(dash_card(ui, w3, ins_min, theme::P_PHOSPHOR, "TOP TALKERS", |ui| {
                        if top_talkers.is_empty() {
                            ui.label(egui::RichText::new("no active connections").monospace().size(9.0).color(c_dim));
                        }
                        for (name, count) in &top_talkers {
                            ui.horizontal(|ui| {
                                // "<exited>" etc. are resolver placeholders, not process names.
                                let placeholder = name.starts_with('<');
                                let shown = if placeholder { format!("{} (unresolved PID)", name) } else { name.clone() };
                                let short: String = shown.chars().take(34).collect();
                                ui.label(egui::RichText::new(short).monospace().size(theme::FS_SM)
                                    .color(if placeholder { c_dim } else { c_txt }));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(egui::RichText::new(count.to_string()).monospace().size(10.0)
                                        .color(theme::P_PHOSPHOR).strong());
                                });
                            });
                            let frac = *count as f32 / max_talk as f32;
                            let (bar, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
                            ui.painter().rect_filled(bar, 0.0, DASH_TRACK);
                            let fill = egui::Rect::from_min_size(bar.min, egui::vec2(bar.width() * frac, bar.height()));
                            ui.painter().rect_filled(fill, 0.0, theme::COLOR_GOLD_BRIGHT);
                            ui.add_space(3.0);
                        }
                    }));
                    // RECENT SIGNALS
                    meas[1] = meas[1].max(dash_card(ui, w3, ins_min, c_amber, "RECENT SIGNALS", |ui| {
                        if recent.is_empty() {
                            ui.label(egui::RichText::new("no signals yet \u{2014} all clear").monospace().size(9.0).color(c_dim));
                        }
                        for (tag, detail) in &recent {
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(egui::RichText::new(format!("[{}]", tag)).monospace().size(theme::FS_XS).color(c_amber));
                                // Elide to the card's width rather than a fixed char count.
                                ui.add(egui::Label::new(egui::RichText::new(detail.as_str())
                                    .monospace().size(theme::FS_XS).color(c_txt)).truncate())
                                    .on_hover_text(detail.as_str());
                            });
                        }
                    }));
                });
                ui.add_space(gap);

                // ── Composition row: traffic mix + top origins + NEW TODAY ─
                let w2 = dash_col_w(ui, 3, gap);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    // TRAFFIC COMPOSITION
                    meas[2] = meas[2].max(dash_card(ui, w2, cmp_min, c_udp, "TRAFFIC COMPOSITION", |ui| {
                        ui.label(egui::RichText::new("CLASSIFICATION").monospace().size(8.0).color(c_dim));
                        let (r1, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 11.0), egui::Sense::hover());
                        dash_stacked_bar(ui.painter(), r1,
                            &[(cls_friend, c_green), (cls_routine, theme::COLOR_ROUTINE), (cls_unexpl, c_gold),
                              (cls_unident, egui::Color32::from_rgb(120, 104, 60)),
                              (cls_foe, c_foe), (cls_endpts, egui::Color32::from_rgb(60, 58, 50))]);
                        ui.add_space(2.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(egui::RichText::new(format!("\u{25CF} {} friend", cls_friend)).monospace().size(8.5).color(c_green));
                            ui.label(egui::RichText::new(format!("\u{25CF} {} routine", cls_routine)).monospace().size(8.5).color(theme::COLOR_ROUTINE))
                                .on_hover_text(guide_tip("routine"));
                            ui.label(egui::RichText::new(format!("\u{25CF} {} unexplained", cls_unexpl)).monospace().size(8.5).color(c_gold))
                                .on_hover_text(guide_tip("unknown"));
                            if cls_unident > 0 {
                                ui.label(egui::RichText::new(format!("\u{25CF} {} unidentified", cls_unident)).monospace().size(8.5)
                                    .color(egui::Color32::from_rgb(150, 130, 80)))
                                    .on_hover_text("Programs Windows won't name without Administrator, and Windows' own leftover sockets.");
                            }
                            ui.label(egui::RichText::new(format!("\u{25CF} {} foe", cls_foe)).monospace().size(8.5).color(c_foe));
                            ui.label(egui::RichText::new(format!("\u{25CF} {} endpoints", cls_endpts)).monospace().size(8.5).color(c_dim))
                                .on_hover_text("UDP and listening sockets \u{2014} no single remote peer to judge.");
                        });
                        ui.add_space(7.0);
                        ui.label(egui::RichText::new("PROTOCOL").monospace().size(8.0).color(c_dim));
                        let (r2, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 11.0), egui::Sense::hover());
                        dash_stacked_bar(ui.painter(), r2,
                            &[(active, theme::P_PHOSPHOR), (udp, c_udp)]);
                        ui.add_space(2.0);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.label(egui::RichText::new(format!("\u{25CF} {} TCP", active)).monospace().size(8.5).color(theme::P_PHOSPHOR));
                            ui.label(egui::RichText::new(format!("\u{25CF} {} UDP", udp)).monospace().size(8.5).color(c_udp));
                        });
                    }));
                    // TOP ORIGINS
                    meas[2] = meas[2].max(dash_card(ui, w2, cmp_min, c_teal, "TOP ORIGINS", |ui| {
                        if countries.is_empty() {
                            ui.label(egui::RichText::new("no geolocated peers yet").monospace().size(9.0).color(c_dim));
                        }
                        for (name, count) in &countries {
                            ui.horizontal(|ui| {
                                let short: String = name.chars().take(26).collect();
                                ui.label(egui::RichText::new(short).monospace().size(9.5).color(c_txt));
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    ui.label(egui::RichText::new(count.to_string()).monospace().size(10.0)
                                        .color(egui::Color32::from_rgb(120, 200, 220)).strong());
                                });
                            });
                            let frac = *count as f32 / max_cc as f32;
                            let (bar, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 3.0), egui::Sense::hover());
                            ui.painter().rect_filled(bar, 0.0, DASH_TRACK);
                            let fill = egui::Rect::from_min_size(bar.min, egui::vec2(bar.width() * frac, bar.height()));
                            ui.painter().rect_filled(fill, 0.0, c_teal);
                            ui.add_space(3.0);
                        }
                    }));
                    // NEW TODAY (G3): change, not alarm. Fresh lines fade in.
                    meas[2] = meas[2].max(dash_card(ui, w2, cmp_min, theme::P_PHOSPHOR, "NEW TODAY", |ui| {
                        if new_today.is_empty() {
                            ui.add_space(4.0);
                            ui.label(egui::RichText::new("\u{2714} Nothing new today").monospace().size(theme::FS_SM).color(c_green));
                            ui.label(egui::RichText::new("Every program, destination, device and network is one ThoughtSlayer has seen before.")
                                .monospace().size(theme::FS_XS).color(c_dim));
                        }
                        let mut fading = false;
                        for (ts, kind, text) in new_today.iter().take(7) {
                            let age = (now - ts).max(0.0) as f32;
                            let a = (age / 1.2).clamp(0.0, 1.0);
                            if a < 1.0 { fading = true; }
                            let fade = |c: egui::Color32| egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), (a * 255.0) as u8);
                            let tag_col = match kind {
                                FirstKind::Program => theme::P_PHOSPHOR,
                                FirstKind::Destination => theme::COLOR_UNKNOWN,
                                FirstKind::Device | FirstKind::Network => c_teal,
                                FirstKind::RoadsOut => theme::SEV_HIGH,
                                FirstKind::Download => theme::SEV_MEDIUM,
                                FirstKind::Startup => theme::COLOR_GOLD_BRIGHT,
                            };
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.0;
                                ui.label(egui::RichText::new(fmt_hms(*ts).chars().take(5).collect::<String>())
                                    .monospace().size(theme::FS_XS).color(fade(c_dim)));
                                ui.label(egui::RichText::new(kind.tag()).monospace().size(theme::FS_XS).color(fade(tag_col)));
                                ui.add(egui::Label::new(egui::RichText::new(text.as_str()).monospace().size(theme::FS_XS)
                                    .color(fade(c_txt))).truncate()).on_hover_text(text.as_str());
                            });
                        }
                        if new_today.len() > 7 {
                            ui.label(egui::RichText::new(format!("+{} more today", new_today.len() - 7)).monospace().size(theme::FS_XS).color(c_dim));
                        }
                        if fading { ui.ctx().request_repaint_after(std::time::Duration::from_millis(33)); }
                    }));
                });
                ui.add_space(4.0);
                content_h = ui.min_rect().bottom() - top_y;
            });

        // Feed this frame's measurements back for next frame's layout.
        self.dash_row_nat = meas;
        self.dash_nat_total = (content_h - extra).max(0.0);

        // ── Apply deferred actions ─────────────────────────────────
        if act_decoy.get() { self.toggle_deception(); }
        if act_check.get() { let t = ui.input(|i| i.time); self.run_safety_check(t); }
        if act_soar.get() { self.toggle_soar(); }
        if act_reload.get() { self.reload_intel(); }
        if act_update.get() && self.blocklist_rx.is_none() { self.start_blocklist_update(); }
        if go_incidents.get() {
            // The bottom tabs only exist in MONITOR view — switching the tab alone
            // left the user on the dashboard with nothing visibly happening.
            self.bottom_tab = BottomTab::Incidents;
            self.view = MainView::Monitor;
        }
    }

    /// Record a structured `SecuritySignal` AND surface it to the human — one
    /// funnel so a typed detection also shows up as an alert + timeline marker.
    /// Used by detectors that don't otherwise alert (deception tripwire, UEBA).
    fn emit_signal(&mut self, sig: SecuritySignal) {
        let tag = match sig.kind {
            SignalKind::IntelHit | SignalKind::AsnDrop | SignalKind::Masquerade
            | SignalKind::SpawnChain | SignalKind::IocHashHit | SignalKind::Tripwire
            | SignalKind::KernelBlock | SignalKind::BinarySwap | SignalKind::CanaryName
            | SignalKind::IdentityShift | SignalKind::BrowserDebug => AlertTag::Foe,
            SignalKind::NetPathChange | SignalKind::SideloadEgress | SignalKind::BrowserSecrets
            | SignalKind::ClipboardSwap
                if sig.severity >= 75 => AlertTag::Foe,
            SignalKind::HoneypotFlag | SignalKind::Beaconing | SignalKind::MinerSignature => AlertTag::Honeypot,
            SignalKind::PolicyViolation => AlertTag::Policy,
            _ => AlertTag::Warn,
        };
        // A6: a rule you created silences this alert (the signal still feeds
        // correlation and playbooks — a real incident still surfaces).
        if !sig.process.is_empty() {
            let publisher = self.records.iter()
                .find(|r| (sig.pid > 4 && r.pid == sig.pid) || r.process_name.eq_ignore_ascii_case(&sig.process))
                .filter(|r| r.signed && !r.sig_pending).map(|r| r.signer.clone())
                // A program with no connections (a clipboard tool, a file opener):
                // its own file's verdict, if known.
                .or_else(|| (sig.pid > 4).then(|| self.resolver.resolve(sig.pid).1)
                    .filter(|p| !p.is_empty())
                    .and_then(|p| self.resolver.cached_signing(&p))
                    .filter(|(signed, _)| *signed).map(|(_, s)| s))
                .unwrap_or_default();
            if self.tuning.suppresses(sig.kind.tag(), &sig.process, &publisher, sig.ts) {
                self.record_signal(sig);
                return;
            }
        }
        // Prefix the human message with the ATT&CK technique so the alert log
        // reads like an EDR feed (e.g. "[T1046] TRIPWIRE: ...").
        let msg = format!("[{}] {}", sig.kind.attack_technique(), sig.detail);
        self.push_threat_alert(sig.ts, msg, tag);
        self.record_signal(sig);
    }

    /// Push a threat alert to the alert panel AND record it as a timeline
    /// marker (F10). The timeline ring is bounded to the most recent 500.
    fn push_threat_alert(&mut self, now: f64, msg: impl Into<String>, tag: AlertTag) {
        let msg = msg.into();
        self.alert_events.push((now, tag, msg.clone()));
        if self.alert_events.len() > 500 {
            let excess = self.alert_events.len() - 500;
            self.alert_events.drain(0..excess);
        }
        self.alerts.push_threat(msg, tag);
    }

    /// Ingest a security signal into correlation + the signal bus, and let the
    /// SOAR-lite playbooks evaluate a response (no-op while disarmed).
    fn record_signal(&mut self, sig: SecuritySignal) {
        // Ancestry lets detections across a process tree (Office → PowerShell
        // → certutil) correlate into one incident. Cached PPID snapshot; only
        // runs per signal, not per connection.
        let lineage = if sig.pid > 4 { self.resolver.resolve_lineage(sig.pid) } else { Vec::new() };
        self.correlation.ingest_with_lineage(&sig, &lineage);
        // SOAR-lite: evaluate response playbooks against this signal (no-op when
        // disarmed; dry-run playbooks only log what they *would* do).
        let actions = self.playbook.evaluate(&sig, sig.ts);
        if !actions.is_empty() {
            self.execute_playbook_actions(actions, sig.ts);
        }
        self.flag_for_evidence(&sig);
        self.signals.push(sig);
    }

    /// A detection names a program: it is not ROUTINE for a while, and the
    /// rows it names are re-assessed at once (C1/C2).
    fn flag_for_evidence(&mut self, sig: &SecuritySignal) {
        let tag = sig.kind.tag();
        if sig.pid > 4 { self.flagged_pids.insert(sig.pid, (tag, sig.ts)); }
        let name = sig.process.trim().to_ascii_lowercase();
        let named = !name.is_empty() && !crate::core::process_resolver::is_placeholder_name(&name)
            && name != "lan" && name != "dns" && name != "network";
        if named { self.flagged_names.insert(name.clone(), (tag, sig.ts)); }
        let rows: Vec<usize> = self.records.iter().enumerate()
            .filter(|(_, r)| (sig.pid > 4 && r.pid == sig.pid) || (named && r.process_name.eq_ignore_ascii_case(&name)))
            .map(|(i, _)| i).collect();
        for i in rows { self.assess_record(i, sig.ts); }
    }

    /// Gather everything known about one connection for the evidence ledger.
    fn evidence_input(&self, r: &ConnectionRecord, now: f64) -> EvidenceInput {
        let udp = r.key.protocol == "UDP" || r.key.remote_addr.is_empty();
        let local = !udp && crate::utils::net::is_local_ip(&r.key.remote_addr);
        let mut i = EvidenceInput {
            classification: r.classification, udp, local_peer: local, inbound: r.inbound,
            system_owned: r.pid <= 4, age_secs: (now - r.first_seen).max(0.0), ..Default::default()
        };
        if udp { return i; }
        i.manual = self.tracker.manual_mark(&r.key.remote_addr);
        if local { return i; }
        if r.intel_hit {
            let why = r.verdict_reason.trim();
            i.intel = Some(if why.is_empty() { "threat list".to_string() } else { why.to_string() });
        }
        i.has_path = !r.process_path.is_empty();
        i.signed = r.signed;
        i.sig_pending = r.sig_pending;
        i.signer = r.signer.clone();
        if i.has_path {
            i.class = self.identity.classify(&r.process_path);
            if !r.sig_pending {
                let (standing, established, usual) =
                    self.identity.standing_info(&r.process_path, r.signed, &r.signer, now);
                i.standing = standing;
                i.established = established;
                i.usual = usual;
            }
            match self.motw_cache.get(&r.process_path) {
                Some((Some(m), created)) if m.from_internet() => {
                    i.download = Some(DownloadFact { host: m.host.clone(), age_secs: created.map(|c| (now - c).max(0.0)) });
                }
                Some(_) => {}
                None => i.download_pending = r.sig_pending || self.file_intel.is_pending(&r.process_path),
            }
        }
        i.dns = if r.inbound {
            DnsFact::NotApplicable
        } else if !self.etw.is_available() {
            DnsFact::NoTelemetry
        } else {
            let host = || self.dns_prov.host_of(&r.key.remote_addr).map(str::to_string)
                .or_else(|| self.dns_cache.get(&r.key.remote_addr).filter(|h| !h.is_empty()).cloned())
                .unwrap_or_else(|| r.key.remote_addr.clone());
            match self.dns_prov.explain(&r.key.remote_addr, r.pid, &r.process_name) {
                Provenance::ResolvedBySelf => DnsFact::SelfResolved(host()),
                Provenance::ResolvedUnknownResolver => DnsFact::UnknownResolver(host()),
                Provenance::ResolvedByOther { name, .. } => DnsFact::OtherResolved(name),
                // "Nobody resolved it" only counts once telemetry was watching
                // when the connection opened.
                Provenance::Unexplained if self.dns_prov.watched_at(r.first_seen, now) => DnsFact::Unresolved,
                Provenance::Unexplained => DnsFact::NotYetWatched,
            }
        };
        i.habit = r.habit;
        i.intent = r.intent;
        i.program = r.process_name.clone();
        i.infra = crate::core::infra::classify(&r.geo.asn);
        if r.signed && !r.sig_pending {
            let host = match &i.dns {
                DnsFact::SelfResolved(h) | DnsFact::UnknownResolver(h) => Some(h.as_str()),
                _ => None,
            };
            i.affinity = crate::core::infra::publisher_affinity(&r.signer, &r.geo.asn, host);
        }
        let org: String = r.geo.asn.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
        i.network = match (org.is_empty(), r.geo.country_code.is_empty()) {
            (false, false) => format!("{} ({})", org, r.geo.country_code),
            (false, true) => org,
            (true, false) => r.geo.country_code.clone(),
            (true, true) => String::new(),
        };
        let fresh = |f: Option<&(&'static str, f64)>| f.filter(|(_, t)| now - t < FLAG_SECS).map(|(tag, _)| *tag);
        i.flagged = fresh(self.flagged_pids.get(&r.pid).filter(|_| r.pid > 4))
            .or_else(|| fresh(self.flagged_names.get(&r.process_name.to_ascii_lowercase())));
        if let Some(c) = r.verdict_reason.strip_prefix(CONTESTED_PREFIX) {
            i.contested = Some(c.to_string());
        }
        if r.verdict_reason == FRIEND_PROCESS_MISMATCH {
            i.extra.push(Factor { weight: -10, text: "on your trusted-programs list by name, but this copy isn't the program you trusted".into() });
        }
        i
    }

    /// Re-weigh one record's evidence (cheap; only called when a fact changed).
    fn assess_record(&mut self, idx: usize, now: f64) {
        let Some(r) = self.records.get(idx) else { return };
        let ev = evidence::assess(&self.evidence_input(r, now));
        let r = &mut self.records[idx];
        if r.evidence == ev { return; }
        let routine_changed = r.evidence.routine != ev.routine;
        r.evidence = ev;
        if routine_changed { self.records_gen = self.records_gen.wrapping_add(1); }
    }

    /// Settle evidence still waiting on a fact (a DNS lookup, a signature,
    /// the download mark). Settled records cost nothing; runs once a second.
    fn refresh_evidence(&mut self, now: f64) {
        let _span = crate::utils::perf::span("refresh_evidence"); // TS_PERF=1 only
        if now - self.last_evidence_tick < 1.0 { return; }
        self.last_evidence_tick = now;
        let rows: Vec<usize> = self.records.iter().enumerate()
            .filter(|(_, r)| !r.evidence.settled || !r.evidence.assessed)
            .map(|(i, _)| i).collect();
        for i in rows { self.assess_record(i, now); }
    }

    /// Identity (C3): record this binary's final verdict against its name's
    /// usual self, raise IMPOSTOR on a shift, and settle trusted-by-name rows.
    fn observe_identity(&mut self, path: &str, signed: bool, signer: &str, now: f64) {
        // Only programs: a file behind nothing but PID 0/4 (the kernel's own
        // image) is Windows itself, not an identity to learn or judge.
        if !self.records.iter().any(|r| r.process_path == path && r.pid > 4) { return; }
        let verdict = self.identity.observe(path, signed, signer, now);
        if verdict == IdentityVerdict::New {
            let name = identity::exe_name(path);
            let class = self.identity.classify(path);
            let who = if signed && !signer.trim().is_empty() { signer.trim().to_string() } else { "unsigned".to_string() };
            self.firsts.note(FirstKind::Program, format!("prog|{}", name),
                format!("{} went online for the first time ({}, {})", name, who, class.label()), now);
            // P9: unsigned or freshly downloaded → watch its first 10 minutes (no alert).
            let fresh = self.fresh_download(path, now);
            if !signed || fresh {
                let download = match self.motw_cache.get(path) {
                    Some((Some(m), created)) if m.from_internet() => {
                        let from = if m.host.is_empty() { "the internet".to_string() } else { m.host.clone() };
                        match created { Some(c) => format!("downloaded from {} {}", from, evidence::age_text((now - c).max(0.0))),
                                        None => format!("downloaded from {}", from) }
                    }
                    _ => String::new(),
                };
                let pids = self.records.iter().filter(|r| r.pid > 4 && r.process_path == path).map(|r| r.pid).collect();
                self.probation.open(crate::core::probation::Probation {
                    name: name.clone(), path: path.to_string(), publisher: if signed { signer.trim().to_string() } else { String::new() },
                    signed, download, started: now, pids, dests: Default::default(), sent: 0, received: 0,
                    children: Default::default(), detections: Vec::new(),
                });
            }
        }
        if let IdentityVerdict::Shift { usual, seen_publisher, seen_class, severity } = verdict {
            let (pid, name, ip) = self.records.iter()
                .find(|r| r.process_path.eq_ignore_ascii_case(path))
                .map(|r| (r.pid, r.process_name.clone(),
                          (!r.key.remote_addr.is_empty()).then(|| r.key.remote_addr.clone())))
                .unwrap_or_else(|| (0, identity::exe_name(path), None));
            let seen = identity::describe(&seen_publisher, seen_class);
            let detail = format!(
                "IMPOSTOR: {} at {} is {} \u{2014} the {} you have is {}; copying a trusted program's name is how malware hides",
                name, path, seen, name, usual.describe());
            self.emit_signal(SecuritySignal::new(now, pid, name.clone(), ip, SignalKind::IdentityShift, severity, detail));
            self.push_toast(format!("\u{26A0} IMPOSTOR: {} in {}", name, seen_class.label()), theme::COLOR_FOE, now);
            if severity >= 80 { sound::play_foe_alert(); }
        }
        // Trusted-by-name rows waiting for this verdict: grant or refuse now.
        let ok = self.identity.trust_ok(path, signed, signer);
        let mut changed: Vec<(ConnectionKey, Classification)> = Vec::new();
        for r in self.records.iter_mut().filter(|r| r.process_path == path && r.verdict_reason == FRIEND_PROCESS_PENDING) {
            if ok {
                r.classification = Classification::Friend;
                r.verdict_reason = FRIEND_PROCESS_REASON.to_string();
                changed.push((r.key.clone(), Classification::Friend));
            } else {
                r.verdict_reason = FRIEND_PROCESS_MISMATCH.to_string();
            }
        }
        if !changed.is_empty() { self.records_gen = self.records_gen.wrapping_add(1); }
        for (k, c) in changed { self.conn_log.reclassify_latest(&k, c); }
    }

    /// Start ThoughtSlayer again as Administrator (the Windows prompt), then
    /// close this copy the normal way (state saved). If the prompt is declined
    /// or fails, nothing changes and the banner says so.
    fn restart_elevated(&mut self, ctx: &egui::Context) {
        match relaunch_as_admin() {
            Ok(()) => {
                self.elevate_note = None;
                if self.freezer.suspended_count() > 0 {
                    // Let the new copy take over frozen programs (they stay frozen).
                    self.quit_confirmed = true;
                    self.freezer.flush();
                }
                self.perform_quit(ctx);
            }
            Err(e) => self.elevate_note = Some(e),
        }
    }

    /// Quit was requested while programs are frozen (A1): keep them frozen
    /// (their network jail stays; THAW is offered again at the next start),
    /// thaw them all first, or stay.
    fn show_quit_prompt(&mut self, ctx: &egui::Context) {
        if !self.quit_prompt { return; }
        let frozen: Vec<(u32, String, String)> = {
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            self.freezer.list().iter().filter(|f| f.suspended)
                .map(|f| (f.pid, f.name.clone(), f.remaining(now))).collect()
        };
        if frozen.is_empty() { self.quit_prompt = false; return; }
        #[derive(PartialEq)]
        enum Choice { None, Keep, Thaw, Stay }
        let mut choice = Choice::None;
        egui::Window::new("quit_with_frozen")
            .title_bar(false)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
            .frame(egui::Frame::window(&ctx.style())
                .fill(egui::Color32::from_rgb(8, 14, 18))
                .stroke(egui::Stroke::new(1.0_f32, theme::COLOR_FROZEN))
                .inner_margin(egui::Margin::same(16.0)))
            .show(ctx, |ui| {
                ui.set_max_width(460.0);
                ui.label(egui::RichText::new(format!("\u{2744} {} PROGRAM{} FROZEN", frozen.len(), if frozen.len() == 1 { " IS" } else { "S ARE" }))
                    .monospace().size(theme::FS_LG).color(theme::COLOR_FROZEN).strong());
                ui.add_space(6.0);
                for (pid, name, rem) in frozen.iter().take(6) {
                    ui.label(egui::RichText::new(format!("  {}  (pid {}) \u{2014} {}", name, pid, rem))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                }
                if frozen.len() > 6 {
                    ui.label(egui::RichText::new(format!("  \u{2026} and {} more", frozen.len() - 6)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                }
                ui.add_space(8.0);
                ui.label(egui::RichText::new("If ThoughtSlayer quits, nothing will thaw them on a timer. Keep them frozen (their network jail stays, and THAW is offered next time ThoughtSlayer starts), or thaw them first?")
                    .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.add(egui::Button::new(egui::RichText::new("KEEP FROZEN & QUIT").monospace().size(theme::FS_SM)
                        .color(theme::COLOR_FROZEN)).fill(theme::COLOR_FROZEN_BG)).clicked() { choice = Choice::Keep; }
                    if ui.button(egui::RichText::new("THAW ALL & QUIT").monospace().size(theme::FS_SM)).clicked() { choice = Choice::Thaw; }
                    if ui.button(egui::RichText::new("STAY").monospace().size(theme::FS_SM)).clicked() { choice = Choice::Stay; }
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) { choice = Choice::Stay; }
        match choice {
            Choice::None => {}
            Choice::Stay => { self.quit_prompt = false; }
            Choice::Keep => {
                self.quit_prompt = false;
                self.quit_confirmed = true;
                self.freezer.flush();
                self.perform_quit(ctx);
            }
            Choice::Thaw => {
                self.quit_prompt = false;
                self.quit_confirmed = true;
                for (pid, _, _) in &frozen { let _ = self.thaw_process(*pid, "before quitting"); }
                self.perform_quit(ctx);
            }
        }
    }

    /// THAW (A1): resume a frozen program and lift its network jail. `why`
    /// words the history line ("by you", "automatically …", "undo").
    fn thaw_process(&mut self, pid: u32, why: &str) -> (String, bool) {
        match self.freezer.thaw(pid) {
            Ok(f) => {
                let lift = if f.jailed || (!f.path.is_empty() && self.is_elevated) {
                    if self.is_elevated {
                        self.fw_worker.submit_program_op(FwOp::Unjail, &f.path, FwOrigin::Manual);
                        "; network jail lift requested"
                    } else {
                        "; its network jail needs Administrator to lift (ALERTS \u{2192} FIREWALL \u{2192} remove all, or run elevated)"
                    }
                } else { "" };
                self.records_gen = self.records_gen.wrapping_add(1);
                (format!("thawed {} (pid {}) {}{}", f.name, f.pid, why, lift), true)
            }
            Err(e) => (format!("not thawed \u{2014} {}", e), false),
        }
    }

    /// Roads-out (D2): judge the watcher's snapshots (taken off-thread, only
    /// when something changed).
    fn process_netpath(&mut self, now: f64) {
        for snap in self.netpath_watch.drain() {
            // A new network: read its kind (public / private) again now.
            if snap.network_changed { self.fw_state_at = 0.0; }
            let findings = self.netpath.on_snapshot(&snap, now);
            self.raise_netpath(findings, now);
        }
    }

    /// "In use: DB-IP City Lite · 2026-09-01 (27 days old) · downloaded —
    /// IP geolocation by DB-IP.com" — what places addresses on the map.
    /// Hostname (reverse-DNS) lookups on/off: effective at once and saved.
    fn set_hostname_lookups(&mut self, on: bool) {
        self.dns.set_enabled(on);
        crate::core::dns::save_enabled(&self.data_dir, on);
    }

    /// TOOLS line for hostname lookups, with the count that proves it: the
    /// lookups the worker actually made.
    fn hostname_status(&self) -> String {
        let total = self.dns.sent();
        let names = |n: u64| format!("{} name{}", n, if n == 1 { "" } else { "s" });
        match self.dns.sent_since_off() {
            None => format!("ON \u{2014} {} asked of your DNS server this session.", names(total)),
            Some(0) if total == 0 => "OFF \u{2014} no names asked this session.".into(),
            Some(0) => format!("OFF \u{2014} none asked since you switched it off ({} before).", names(total)),
            Some(k) => format!("OFF \u{2014} {} asked since you switched it off (already on its way then).", names(k)),
        }
    }

    fn geoip_status(&self, now: f64) -> String {
        match self.geo.city_info() {
            None => "No GeoIP database \u{2014} addresses can't be placed on the map.".into(),
            Some(i) => {
                let days = ((now - i.built as f64) / 86_400.0).max(0.0).round() as i64;
                let age = if days <= 1 { "current".to_string() } else if days < 60 { format!("{} days old", days) }
                          else { format!("{} months old", days / 30) };
                format!("In use: {} \u{00B7} {} ({}) \u{00B7} {}{}", i.name(), i.date(), age,
                    if i.path.is_some() { "downloaded" } else { "built into ThoughtSlayer" },
                    i.attribution().map_or(String::new(), |a| format!(" \u{2014} {}", a)))
            }
        }
    }

    /// A GeoIP update finished: use the new databases and place the current
    /// connections again with them.
    fn poll_geo_update(&mut self) {
        let Some(result) = self.geo_updater.poll() else { return };
        match result {
            Ok(u) => {
                self.geo.reload();
                for r in self.records.iter_mut() {
                    if !r.key.remote_addr.is_empty() { r.geo = self.geo.lookup(&r.key.remote_addr); }
                }
                self.records_gen = self.records_gen.wrapping_add(1);
                self.map_nodes_at = 0.0;
                self.alerts.push(format!("GeoIP updated: {} {} and {} {} \u{2014} {} (licence CC BY 4.0)",
                    u.city.name(), u.city.date(), u.asn.name(), u.asn.date(),
                    u.city.attribution().unwrap_or("")), AlertTag::Info);
                self.action_view.note = Some(("GeoIP database updated".into(), true));
            }
            Err(e) => {
                self.alerts.push(format!("GeoIP update failed \u{2014} nothing changed: {}", e), AlertTag::Warn);
                self.action_view.note = Some((format!("GeoIP update failed: {}", e), false));
            }
        }
    }

    /// The kind of network this PC is on, from Windows Firewall's current
    /// profile. Several at once (e.g. Wi-Fi + Ethernet) can't be told apart
    /// per connection, so that reads as Unknown rather than a guess.
    fn net_kind(&self) -> crate::core::door_usage::NetKind {
        use crate::core::door_fix::Profile;
        use crate::core::door_usage::NetKind;
        match self.fw_state.current.as_slice() {
            [Profile::Public] => NetKind::Public,
            [Profile::Private] => NetKind::Private,
            [Profile::Domain] => NetKind::Work,
            _ => NetKind::Unknown,
        }
    }

    /// Windows Firewall's state and the current network kind, read off the UI
    /// thread no more often than `every` seconds (EXPOSURE on screen: 60 s;
    /// otherwise 10 min; at once after a network change).
    fn refresh_fw_state(&mut self, now: f64, every: f64) {
        if let Some(rx) = &self.fw_state_rx {
            if let Ok(st) = rx.try_recv() { self.fw_state = st; self.fw_state_rx = None; }
        }
        if self.fw_state_rx.is_none() && now - self.fw_state_at >= every {
            self.fw_state_at = now;
            let (tx, rx) = std::sync::mpsc::channel();
            let spawned = std::thread::Builder::new().name("fw_state".into()).spawn(move || {
                let _ = tx.send(crate::core::door_fix::probe_state());
                crate::utils::wake::wake();
            });
            if spawned.is_ok() { self.fw_state_rx = Some(rx); }
        }
    }

    /// EXPOSURE learning, once a minute: every door open to other computers
    /// was watched for this long (a gap — sleep, hibernation — doesn't count).
    fn tick_doors(&mut self, now: f64) {
        self.refresh_fw_state(now, 600.0);
        if now - self.door_watch_at < 60.0 { return; }
        let dt = if self.door_watch_at == 0.0 { 0.0 } else { (now - self.door_watch_at).min(120.0) };
        self.door_watch_at = now;
        let (doors, _) = self.exposure_doors();
        let mut keys: Vec<String> = doors.iter().filter(|d| d.reach.open_to_others() && !d.decoy)
            .map(|d| crate::core::door_fix::Target::for_door(d.tcp, d.port).key).collect();
        keys.sort();
        keys.dedup();
        for k in keys { self.door_usage.observe_open(&k, now, dt); }
    }

    /// Surface roads-out findings, loud only when it matters (Calm): ≥ 60 is
    /// an alert (+ toast from 70), 20–59 a quiet note on the signal bus,
    /// below that an info line (a new network being learned).
    fn raise_netpath(&mut self, findings: Vec<NetPathFinding>, now: f64) {
        for f in findings {
            let what = match f.what {
                NetPathWhat::Hosts | NetPathWhat::HostsRelocated => "hosts file",
                NetPathWhat::Proxy => "proxy",
                NetPathWhat::Dns => "DNS servers",
                NetPathWhat::Gateway => "router",
                NetPathWhat::NewNetwork => "network",
            };
            let changed = if f.before.is_empty() { String::new() }
                else { format!(" [before: {} \u{2192} now: {}]", f.before, f.after) };
            match f.what {
                NetPathWhat::NewNetwork => {
                    self.firsts.note(FirstKind::Network, format!("net|{}", f.after), f.summary.clone(), now);
                }
                _ if f.severity >= 20 => {
                    self.firsts.note(FirstKind::RoadsOut, format!("roads|{}|{}", what, f.after), format!("the {} changed: {}", what, f.summary), now);
                }
                _ => {}
            }
            let detail = format!("ROADS-OUT: {}{}", f.summary, changed);
            if f.severity >= 60 {
                self.emit_signal(SecuritySignal::new(now, 0, "network", None, SignalKind::NetPathChange, f.severity, detail));
                if f.severity >= 70 {
                    self.push_toast(format!("\u{26A0} ROADS-OUT: the {} changed \u{2014} see ALERTS", what), theme::COLOR_FOE, now);
                }
                if f.severity >= 80 { sound::play_foe_alert(); }
            } else if f.severity >= 20 {
                self.record_signal(SecuritySignal::new(now, 0, "network", None, SignalKind::NetPathChange, f.severity, detail.clone()));
                self.alerts.push(detail, AlertTag::Info);
            } else {
                self.alerts.push(detail, AlertTag::Info);
            }
        }
    }

    /// Gather what an action would touch (A3) — local data only.
    fn impact_input(&self, a: &Action) -> ac::ImpactInput {
        let mut i = ac::ImpactInput::default();
        match a {
            Action::CloseDoor { target, .. } => {
                // Who holds the door's ports open (from EXPOSURE's own list).
                if let Some((_, doors, _)) = &self.exposure_cache {
                    let mut v: Vec<String> = doors.iter()
                        .filter(|d| d.reach.open_to_others()
                            && if d.tcp { target.tcp.contains(&d.port) } else { target.udp.contains(&d.port) })
                        .map(|d| match self.table.services.get(&d.pid) {
                            Some(s) if crate::core::process_resolver::is_placeholder_name(&d.name) => s.label.clone(),
                            _ => d.name.clone(),
                        })
                        .collect();
                    v.sort();
                    v.dedup();
                    i.door_programs = v;
                }
            }
            Action::BlockIp(_) | Action::Kick(_) => {
                let ip = match a {
                    Action::BlockIp(ip) => ip.clone(),
                    Action::Kick(keys) => keys.first().map(|k| k.remote_addr.clone()).unwrap_or_default(),
                    _ => String::new(),
                };
                let mut hosts: Vec<String> = Vec::new();
                if let Some(h) = self.dns_prov.host_of(&ip) { hosts.push(h.to_string()); }
                if let Some(h) = self.dns_cache.get(&ip).filter(|h| !h.is_empty()) {
                    if !hosts.iter().any(|x| x.eq_ignore_ascii_case(h)) { hosts.push(h.clone()); }
                }
                i.ip_hosts = hosts;
                let mut now_progs: Vec<String> = self.records.iter()
                    .filter(|r| r.key.remote_addr == ip && !matches!(r.state.as_str(), "CLOSED" | "TIME_WAIT"))
                    .map(|r| r.process_name.clone()).collect();
                now_progs.sort();
                now_progs.dedup();
                i.ip_programs_now = now_progs;
                let hist: std::collections::HashSet<&str> = self.conn_log.entries().iter()
                    .filter(|e| e.remote_addr == ip).map(|e| e.process_name.as_str()).collect();
                i.ip_programs_history = hist.len();
                i.ip_org = self.records.iter().find(|r| r.key.remote_addr == ip)
                    .map(|r| r.geo.asn.clone()).unwrap_or_default();
            }
            Action::EndProcess { pid, .. } | Action::Freeze { pid, .. } => {
                i.windows = window_titles(*pid);
            }
            _ => {}
        }
        i
    }

    /// Loopback sentinel (D4): pair a browser's accepted local connection with
    /// the program on the other end, whichever row arrived first.
    fn check_loopback(&mut self, idx: usize, now: f64) {
        let Some(r) = self.records.get(idx) else { return };
        let sig = |r: &ConnectionRecord| if r.process_path.is_empty() || r.sig_pending { None } else { Some(r.signed) };
        let me = Side { pid: r.pid, name: &r.process_name, local_port: r.key.local_port,
                        remote_port: r.key.remote_port, inbound: r.inbound, signed: sig(r), chain: &r.spawn_chain };
        let mut pairs: Vec<(usize, u32, String, u16)> = Vec::new();
        if me.inbound && crate::core::loopback::is_browser(me.name) {
            self.loopback_watch.browser_serving(&me);
            let client_key = ConnectionKey {
                protocol: r.key.protocol.clone(), local_addr: r.key.remote_addr.clone(), local_port: r.key.remote_port,
                remote_addr: r.key.local_addr.clone(), remote_port: r.key.local_port,
            };
            if let Some(&ci) = self.record_map.get(&client_key) {
                pairs.push((ci, r.pid, r.process_name.clone(), r.key.local_port));
            }
        } else if let Some((bpid, bname)) = self.loopback_watch.target_of(&me) {
            pairs.push((idx, bpid, bname, r.key.remote_port));
        }
        for (ci, bpid, bname, port) in pairs {
            let Some(c) = self.records.get(ci) else { continue };
            let side = Side { pid: c.pid, name: &c.process_name, local_port: c.key.local_port,
                              remote_port: c.key.remote_port, inbound: c.inbound, signed: sig(c), chain: &c.spawn_chain };
            let Some(f) = self.loopback_watch.judge(&side, bpid, &bname, port) else { continue };
            let s = SecuritySignal::new(now, f.client_pid, f.client.clone(), None, SignalKind::BrowserDebug, f.severity, f.detail);
            if f.loud {
                self.emit_signal(s);
                self.push_toast(format!("\u{26A0} BROWSER-DEBUG: {} is inside {}", f.client, f.browser), theme::COLOR_FOE, now);
                sound::play_foe_alert();
            } else {
                self.record_signal(s);
            }
        }
    }

    /// The program at `path` was downloaded from the internet within the last
    /// week (its Mark-of-the-Web, D1).
    fn fresh_download(&self, path: &str, now: f64) -> bool {
        match self.motw_cache.get(path) {
            Some((Some(m), created)) if m.from_internet() =>
                created.map_or(true, |c| now - c < crate::core::evidence::FRESH_DOWNLOAD_SECS),
            _ => false,
        }
    }

    /// Surface a web-service finding (D5): unsigned → alert; signed → a quiet
    /// note on the signal bus (correlation still sees it).
    fn raise_webservice(&mut self, f: WebServiceFinding, pid: u32, name: &str, now: f64) {
        let sig = SecuritySignal::new(now, pid, name.to_string(), None, SignalKind::WebServiceAbuse, f.severity, f.detail);
        if f.loud {
            self.emit_signal(sig);
            self.push_toast(format!("\u{26A0} WEB-SERVICE: {} \u{2192} {}", name, f.service), theme::SEV_MEDIUM, now);
        } else {
            self.record_signal(sig);
        }
    }

    /// FRESH-DOWNLOAD (D1): judge a program's first public outbound
    /// connection against its Mark-of-the-Web. Once per path per session
    /// (once ever for a report); needs the file verdict to have landed.
    #[allow(clippy::too_many_arguments)]
    fn check_download(&mut self, path: &str, signed: bool, pid: u32, name: &str, ip: &str, port: u16, now: f64) {
        let Some((motw, created)) = self.motw_cache.get(path).cloned() else { return };
        if !self.download_checked.insert(path.to_ascii_lowercase()) { return; }
        if self.download_checked.len() > 20_000 { self.download_checked.clear(); }
        let Some(m) = motw else { return };
        if m.from_internet() {
            let from = if m.host.is_empty() { "the internet".to_string() } else { m.host.clone() };
            let when = created.map(|c| format!(", {}", evidence::age_text((now - c).max(0.0)))).unwrap_or_default();
            self.firsts.note(FirstKind::Download, format!("dl|{}", path.to_ascii_lowercase()),
                format!("{} went online \u{2014} downloaded from {}{}{}", name, from, when,
                    if signed { "" } else { " (unsigned)" }), now);
        }
        if self.identity.download_reported(path) { return; }
        let class = self.identity.classify(path);
        let age = created.map(|c| (now - c).max(0.0));
        let Some(f) = provenance::judge_download(&DownloadCase { signed, class, motw: &m, age_secs: age }) else { return };
        if !self.identity.mark_download_reported(path) { return; }
        let from = if m.host.is_empty() { "the internet".to_string() } else { m.host.clone() };
        let via = if m.referrer_host.is_empty() || m.referrer_host == m.host { String::new() }
                  else { format!(" (link on {})", m.referrer_host) };
        let when = age.map(|a| format!(" {}", evidence::age_text(a))).unwrap_or_default();
        let asn = self.records.iter().find(|r| r.key.remote_addr == ip)
            .map(|r| r.geo.asn.clone()).unwrap_or_default();
        let dest = if asn.is_empty() { format!("{}:{}", ip, port) } else { format!("{}:{} ({})", ip, port, asn) };
        let notes = if f.notes.is_empty() { String::new() } else { format!(" \u{2014} {}", f.notes.join(", ")) };
        let detail = format!("DOWNLOADED: {} was downloaded from {}{}{}, is not signed, and is now connecting to {}{}",
            name, from, when, via, dest, notes);
        self.emit_signal(SecuritySignal::new(now, pid, name.to_string(), Some(ip.to_string()),
            SignalKind::FreshDownload, f.severity, detail));
        self.push_toast(format!("\u{2B07} DOWNLOADED + ONLINE: {} (from {})", name, from), theme::SEV_MEDIUM, now);
    }

    /// P6: a program running from a removable drive made its first public
    /// connection (once per path per session).
    #[allow(clippy::too_many_arguments)]
    fn check_removable(&mut self, path: &str, signed: bool, pid: u32, name: &str, ip: &str, port: u16, now: f64) {
        if path.is_empty() || !self.removable.on_removable(path, now, crate::core::removable::drive_type) { return; }
        if !self.removable.first(path) { return; }
        let org = self.records.iter().find(|r| r.key.remote_addr == ip).map(|r| r.geo.asn.clone()).unwrap_or_default();
        let dest = if org.is_empty() { format!("{}:{}", ip, port) } else { format!("{}:{} ({})", ip, port, org) };
        let detail = format!("USB-RUN: {} (pid {}) runs from a removable drive ({}) and just connected to {} \u{2014} {}",
            name, pid, path, dest, if signed { "signed (a portable app?)" } else { "unsigned" });
        self.emit_signal(SecuritySignal::new(now, pid, name.to_string(), Some(ip.to_string()), SignalKind::RemovableRun,
            crate::core::removable::severity(signed), detail));
        if !signed { self.push_toast(format!("\u{26A0} USB-RUN: {} from a removable drive went online", name), theme::SEV_MEDIUM, now); }
    }

    /// Carry out the concrete actions a playbook decided on. Dry-run and
    /// not-elevated cases only annotate; real block/kill are gated + audited.
    fn execute_playbook_actions(&mut self, actions: Vec<PlannedAction>, now: f64) {
        for a in actions {
            match a.kind {
                ActionKind::Toast => {
                    self.push_toast(
                        format!("\u{1F916} {}: {}", a.playbook, a.reason),
                        theme::COLOR_UNKNOWN, now,
                    );
                }
                ActionKind::FirewallBlock => {
                    let ip = match &a.target_ip {
                        Some(ip) if !ip.is_empty() => ip.clone(),
                        _ => continue, // no routable peer to block
                    };
                    if a.dry_run {
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] DRY-RUN would firewall-block {} \u{2014} {}", a.playbook, ip, a.reason),
                            AlertTag::Warn);
                    } else if !self.is_elevated {
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] SOAR block skipped (not elevated): {}", a.playbook, ip),
                            AlertTag::Warn);
                    } else if !self.queue_block(&ip, None, FwOrigin::Soar { playbook: a.playbook.clone() }) {
                        // Already blocked (or a block is in flight) — nothing to run.
                        self.soar_audit(&format!("BLOCK ip={} playbook={} result=\"already blocked / in progress\"", ip, a.playbook));
                    }
                }
                ActionKind::KillProcess => {
                    if is_protected_process(&a.process) {
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] SOAR refused to kill protected process {} (pid {})",
                                a.playbook, a.process, a.target_pid),
                            AlertTag::Warn);
                    } else if a.dry_run {
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] DRY-RUN would kill {} (pid {}) \u{2014} {}",
                                a.playbook, a.process, a.target_pid, a.reason),
                            AlertTag::Warn);
                    } else if !self.is_elevated {
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] SOAR kill skipped (not elevated): {} pid {}",
                                a.playbook, a.process, a.target_pid),
                            AlertTag::Warn);
                    } else {
                        let ok = kill_process(a.target_pid);
                        let tag = if ok { AlertTag::Foe } else { AlertTag::Warn };
                        self.push_threat_alert(now,
                            format!("\u{1F916} [{}] SOAR {} {} (pid {})", a.playbook,
                                if ok { "KILLED" } else { "failed to kill" }, a.process, a.target_pid),
                            tag);
                        self.soar_audit(&format!("KILL process={} pid={} playbook={} result={}",
                            a.process, a.target_pid, a.playbook, ok));
                    }
                }
            }
        }
    }

    /// Append one line to data/soar_audit.log (tamper-evident-ish flat log of
    /// every real SOAR action taken).
    fn soar_audit(&self, line: &str) {
        use std::io::Write;
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let path = self.data_dir.join("soar_audit.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "[{}] {}", ts, line);
        }
    }

    /// Toggle the global SOAR kill-switch (arm/disarm response playbooks).
    fn toggle_soar(&mut self) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let new_state = !self.playbook.is_armed();
        self.playbook.set_armed(new_state);
        let msg = if new_state {
            format!("SOAR ARMED \u{2014} {}/{} playbook(s) enabled (dry-run until you edit playbooks.json)",
                self.playbook.enabled_count(), self.playbook.playbook_count())
        } else {
            "SOAR DISARMED \u{2014} no automated responses will fire".to_string()
        };
        self.push_threat_alert(now, msg, AlertTag::Info);
    }

    /// Drain and apply the connection table's queued context-menu actions
    /// (mark friend/foe, kick, block, geo-resolve, honeypot check).
    fn handle_actions(&mut self, ctx: &egui::Context) {
        for action in self.table.take_actions() {
            match action {
                TableAction::MarkFriend(ip) => {
                    self.tracker.mark_friend(&ip);
                    self.reclassify_ip(&ip, Classification::Friend);
                    self.alerts.push(format!("Marked {} as FRIEND", ip), AlertTag::Friend);
                    sound::play_friend_chime();
                }
                TableAction::MarkFoe(ip) => {
                    self.tracker.mark_foe(&ip);
                    self.reclassify_ip(&ip, Classification::Foe);
                    self.alerts.push(format!("Marked {} as FOE", ip), AlertTag::Foe);
                }
                TableAction::MarkUnknown(ip) => {
                    self.tracker.mark_unknown(&ip);
                    self.reclassify_ip(&ip, Classification::Unknown);
                    self.alerts.push(format!("Marked {} as UNKNOWN", ip), AlertTag::Info);
                }
                TableAction::CopyIP(ip) => {
                    ctx.copy_text(ip);
                }
                TableAction::Inspect(ip, process) => {
                    self.open_inspect(ip, process, None);
                }
                TableAction::ZtAllow(process, ip, port) => {
                    let _ = self.zt_allow(&process, &ip, port);
                }
                TableAction::ZtLearn(process) => {
                    use crate::core::process_policy::LearnScope;
                    let obs = self.zt_observed(&process);
                    let has = |s: &Self| s.tracker.process_policy.as_ref().map_or(false, |e| e.get(&process).is_some());
                    let existed = has(self);
                    let (nc, np) = self.policy_engine().learn(&process, &obs, LearnScope::Exact);
                    // Say what really happened (learn creates nothing from no data).
                    let msg = if !has(self) {
                        format!("Zero-Trust: nothing to learn for {} yet \u{2014} no outside destinations seen", process)
                    } else {
                        format!("Zero-Trust: {} {} \u{2014} learned {} net(s) + {} port(s) from {} destination(s); \
                                 MONITOR flags anything new (POLICY tab to enforce)",
                                if existed { "updated the policy for" } else { "created a MONITOR policy for" },
                                process, nc, np, obs.len())
                    };
                    self.alerts.push(msg, AlertTag::Policy);
                    self.reevaluate_policy(&process);
                }
                TableAction::Explain(id) => self.explain(id),
                TableAction::ShowOnMap(process) => {
                    // Stay in MONITOR with the map docked below, unless it's already full-window.
                    self.set_map_focus(Some(process));
                    if self.view != MainView::Map {
                        self.view = MainView::Monitor;
                        self.bottom_tab = BottomTab::Map;
                    }
                }
                TableAction::CaseFile(process) => {
                    let _ = self.write_case_file(&process, "Saved from the MONITOR".to_string());
                }
                TableAction::Freeze(pid, name, path) => {
                    self.run_action(Action::Freeze { pid, name, path, minutes: DEFAULT_FREEZE_MINUTES });
                    if let Some((note, ok)) = self.action_view.note.clone() {
                        self.alerts.push(note, if ok { AlertTag::Info } else { AlertTag::Warn });
                    }
                }
                TableAction::Thaw(pid) => {
                    let name = self.freezer.get(pid).map(|f| f.name.clone()).unwrap_or_default();
                    self.run_action(Action::Thaw { pid, name });
                    if let Some((note, ok)) = self.action_view.note.clone() {
                        self.alerts.push(note, if ok { AlertTag::Info } else { AlertTag::Warn });
                    }
                }
                TableAction::ResolveGeo(ip) => {
                    self.records_gen = self.records_gen.wrapping_add(1);
                    let geo = self.geo.lookup(&ip);
                    for rec in &mut self.records {
                        if rec.key.remote_addr == ip {
                            rec.geo = geo.clone();
                        }
                    }
                    self.alerts.push(
                        format!("GEO {}: {}", ip, self.records.iter()
                            .find(|r| r.key.remote_addr == ip)
                            .map(|r| r.geo.display())
                            .unwrap_or_else(|| "\u{2014}".to_string())),
                        AlertTag::Info,
                    );
                }
                TableAction::CheckHoneypot(ip) => {
                    if let Some(ref hp) = self.tracker.honeypot {
                        let score = hp.score(&ip);
                        self.alerts.push(
                            format!("Honeypot score for {}: {} ({})",
                                ip, score.total, score.summary),
                            AlertTag::Honeypot,
                        );
                    }
                }
                TableAction::KickConnection(key) => {
                    if let Some(rec) = self.records.iter().find(|r| r.key == key) {
                        let (ok, msg) = self.firewall.kick_connection(
                            &rec.key.local_addr, rec.key.local_port,
                            &rec.key.remote_addr, rec.key.remote_port,
                        );
                        let tag = if ok { AlertTag::Info } else { AlertTag::Warn };
                        self.alerts.push(format!("Kick {}: {}", rec.key.remote_addr, msg), tag);
                    }
                }
                // Firewall changes run on the FirewallWorker; rows get [B] and
                // the alert is raised when netsh actually finishes (drain_firewall)
                // — only if the rule really exists.
                TableAction::BlockIP(ip) => {
                    // A manual block always goes to netsh (idempotent add), so it
                    // also repairs a rule that was deleted outside the app.
                    if !self.fw_worker.submit(FwOp::Block, &ip, FwOrigin::Manual) {
                        self.alerts.push(format!("Block {}: already in progress", ip), AlertTag::Info);
                    }
                }
                TableAction::UnblockIP(ip) => {
                    self.fw_worker.submit(FwOp::Unblock, &ip, FwOrigin::Manual);
                }
                TableAction::KickAndBlock(key) => {
                    let target = self.records.iter()
                        .find(|r| r.key == key)
                        .map(|r| (r.key.local_addr.clone(), r.key.local_port,
                                  r.key.remote_addr.clone(), r.key.remote_port));
                    if let Some((la, lp, ra, rp)) = target {
                        // The kick is one fast SetTcpEntry syscall — do it now so the
                        // live connection dies immediately; the netsh rule follows
                        // on the worker.
                        let (kick_ok, kick_msg) = self.firewall.kick_connection(&la, lp, &ra, rp);
                        if !self.queue_block(&ra, None, FwOrigin::KickAndBlock { kick_ok, kick_msg: kick_msg.clone() }) {
                            let tag = if kick_ok { AlertTag::Info } else { AlertTag::Warn };
                            self.alerts.push(format!("Kick+Block {}: Kick: {} | Block: already blocked / in progress", ra, kick_msg), tag);
                        }
                    }
                }
            }
        }
    }

    // ── Incidents tab (ATT&CK kill-chain correlation) ──────────────
    /// Render correlated incidents — related detections from one process grouped
    /// into ranked ATT&CK technique chains. Snapshots owned display data first so
    /// the `self.correlation` borrow is released before egui rendering.
    fn show_incidents_tab(&mut self, ui: &mut egui::Ui) {
        struct StepView { ts: f64, technique: &'static str, detail: String, count: u32, guide: Option<&'static str> }
        struct IncView {
            id: u64, sev: &'static str, score: u32, process: String,
            pids: String, techniques: String, remotes: String, multistage: bool,
            steps: Vec<StepView>, tree: String, story: field_guide::IncidentStory,
        }
        let views: Vec<IncView> = self.correlation.ranked().iter().map(|inc| IncView {
            id: inc.id,
            sev: inc.severity_label(),
            score: inc.score(),
            // A process-tree incident reads "winword.exe ⇢ powershell.exe".
            process: inc.process_names().join(" \u{21E2} "),
            tree: if inc.is_cross_process() {
                inc.members.iter().map(|(p, n)| format!("{} ({})", n, p)).collect::<Vec<_>>().join(" \u{2192} ")
            } else { String::new() },
            pids: inc.pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "),
            techniques: inc.distinct_techniques().join(" \u{2192} "),
            remotes: inc.remotes.iter().take(5).cloned().collect::<Vec<_>>().join(", "),
            multistage: inc.is_multistage(),
            story: field_guide::describe_incident_from(inc, self.download_origin(&Self::incident_family(inc),
                SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64()).as_ref()),
            steps: inc.chain.iter().map(|s| StepView {
                ts: s.ts, technique: s.technique, detail: s.detail.clone(), count: s.count,
                guide: field_guide::for_signal(s.kind).map(|e| e.id),
            }).collect(),
        }).collect();

        if views.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.label(egui::RichText::new("NO CORRELATED INCIDENTS")
                    .monospace().size(12.0).color(theme::COLOR_TEXT_DIM));
                ui.add_space(4.0);
                ui.label(egui::RichText::new(
                    "Detections from the same process \u{2014} or the same process tree \u{2014} within\n5 minutes group here into ranked MITRE ATT&CK kill-chains.")
                    .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }

        let ms = views.iter().filter(|v| v.multistage).count();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} incident(s)", views.len()))
                .monospace().size(10.0).color(theme::P_PHOSPHOR));
            if ms > 0 {
                ui.label(egui::RichText::new(format!("\u{2014}  {} multi-stage", ms))
                    .monospace().size(10.0).color(egui::Color32::from_rgb(255, 90, 90)));
            }
            ui.label(egui::RichText::new("(ranked by severity)")
                .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
        });
        ui.separator();

        let mut explain_id: Option<&'static str> = None;
        let mut act_on: Option<u64> = None;
        egui::ScrollArea::vertical()
            .id_source("incidents_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for v in &views {
                    let sev_col = match v.sev {
                        "CRITICAL" => theme::SEV_CRITICAL,
                        "HIGH"     => theme::SEV_HIGH,
                        "MEDIUM"   => theme::SEV_MEDIUM,
                        _          => theme::COLOR_TEXT_DIM,
                    };
                    let header = format!("[{}] {}  \u{2014}  score {}  \u{2014}  {}",
                        v.sev, v.process, v.score, v.techniques);
                    let inc_resp = egui::CollapsingHeader::new(
                        egui::RichText::new(header).monospace().size(11.0).color(sev_col))
                        .id_source(format!("incident_{}", v.id))
                        .default_open(v.sev == "CRITICAL")
                        .show(ui, |ui| {
                            // In plain words first; the raw chain follows.
                            ui.label(egui::RichText::new(&v.story.headline).monospace().size(theme::FS_SM)
                                .color(theme::COLOR_TEXT));
                            for n in &v.story.notes {
                                ui.label(egui::RichText::new(n).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                            }
                            ui.horizontal_wrapped(|ui| {
                                if !v.story.first.is_empty() {
                                    ui.label(egui::RichText::new(format!("What to do first: {}", v.story.first))
                                        .monospace().size(theme::FS_XS).color(theme::P_PHOSPHOR));
                                }
                                if ui.small_button(egui::RichText::new("\u{25A3} act on this in ACTIONS").monospace().size(theme::FS_XS))
                                    .on_hover_text("Open this incident in the Action Center: evidence, the program, and what you can do")
                                    .clicked() {
                                    act_on = Some(v.id);
                                }
                            });
                            ui.add_space(3.0);
                            if !v.tree.is_empty() {
                                ui.label(egui::RichText::new(format!("process tree: {}", v.tree))
                                    .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(230, 170, 90)));
                            }
                            if !v.pids.is_empty() {
                                ui.label(egui::RichText::new(format!("PID(s): {}", v.pids))
                                    .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
                            }
                            if !v.remotes.is_empty() {
                                ui.label(egui::RichText::new(format!("remotes: {}", v.remotes))
                                    .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
                            }
                            ui.add_space(3.0);
                            for s in &v.steps {
                                let line = if s.count > 1 {
                                    format!("{}  [{}] {}  (\u{00D7}{})", fmt_hms(s.ts), s.technique, s.detail, s.count)
                                } else {
                                    format!("{}  [{}] {}", fmt_hms(s.ts), s.technique, s.detail)
                                };
                                let g = s.guide.and_then(field_guide::get);
                                let step = ui.add(egui::Label::new(egui::RichText::new(line).monospace().size(9.5)
                                    .color(theme::COLOR_TEXT)).sense(if g.is_some() { egui::Sense::click() } else { egui::Sense::hover() }));
                                if let Some(g) = g {
                                    let step = step.on_hover_text(format!("{} \u{2014} {}\n{}\nShould I worry? {}\n\n\u{1F4D6} Click to open it in the Field Guide",
                                        g.term, g.name, g.plain, g.concern.answer()));
                                    if step.clicked() { explain_id = Some(g.id); }
                                }
                            }
                        });
                    // What the severity and multi-stage labels mean.
                    let mut tip = format!("[{}] \u{2014} {}", v.sev, field_guide::get("severity").map(|e| e.plain).unwrap_or(""));
                    if v.multistage {
                        tip.push_str(&format!("\n\nMULTI-STAGE \u{2014} {}", field_guide::get("multistage").map(|e| e.plain).unwrap_or("")));
                    }
                    tip.push_str("\n\nClick a step to read what it means.");
                    inc_resp.header_response.on_hover_text(tip);
                }
            });
        if let Some(id) = explain_id { self.explain(id); }
        if let Some(id) = act_on {
            self.action_view.select(format!("inc|{}", id));
            self.view = MainView::Actions;
        }
    }
    /// Apply any ETW byte deltas that arrived before the poller created this
    /// `ConnectionKey`'s record (a real race: ETW events can land within the
    /// same tick a connection is first observed). No-op if none are buffered.
    fn apply_pending_etw_bytes(&mut self, key: &ConnectionKey, idx: usize) {
        if let Some((tx, rx)) = self.etw_pending_bytes.remove(key) {
            if let Some(rec) = self.records.get_mut(idx) {
                rec.tx_bytes += tx;
                rec.rx_bytes += rx;
            }
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            if let Some(f) = self.exfil.observe(key, tx, rx, now) {
                self.raise_exfil(f, now);
            }
        }
    }

    /// Surface an upload-heavy flow. The first per process alerts (with a
    /// toast when it also went somewhere new or at an odd hour); repeats
    /// within the cool-down feed only the signal bus.
    fn raise_exfil(&mut self, mut f: ExfilFinding, now: f64) {
        // C6: an unsigned program uploading while nobody was using it.
        let on_its_own_unsigned = self.records.iter()
            .find(|r| r.pid == f.pid && r.key.remote_addr == f.remote)
            .map_or(false, |r| r.intent == Intent::Autonomous && !r.signed && !r.sig_pending && !r.process_path.is_empty());
        if on_its_own_unsigned {
            f.severity = f.severity.saturating_add(10).min(100);
            f.detail.push_str(" \u{2014} unsigned, and it acted on its own (nobody was using it)");
        }
        // P7: it packed an archive in a staging place just before.
        if let Some(a) = self.staging.take_recent(f.pid, now) {
            let file = a.path.rsplit('\\').next().unwrap_or(&a.path).to_string();
            let ago = evidence::age_text((now - a.at).max(0.0));
            f.severity = f.severity.saturating_add(15).min(100);
            f.detail.push_str(&format!(" \u{2014} it packed {} first ({})", file, ago));
            self.record_signal(SecuritySignal::new(now, f.pid, f.process.clone(), Some(f.remote.clone()), SignalKind::ArchiveStaging, 60,
                format!("STAGING: {} created {} in {} {}, then uploaded to {}", f.process, file,
                    a.path.rsplit_once('\\').map(|(d, _)| d).unwrap_or(""), ago, f.remote)));
        }
        let toast = f.loud && f.severity >= 75;
        let msg = format!("\u{26A0} UPLOAD ANOMALY: {} \u{2192} {}", f.process, f.remote);
        let sig = SecuritySignal::new(now, f.pid, f.process, Some(f.remote), SignalKind::ExfilInversion, f.severity, f.detail);
        if f.loud { self.emit_signal(sig); } else { self.record_signal(sig); }
        if toast { self.push_toast(msg, theme::COLOR_FOE, now); }
    }

    // ── ETW kernel telemetry (ROADMAP.md #1) ────────────────────────
    /// Drain parsed ETW events and correlate them into the live records:
    /// `FlowBytes` accumulate onto the matching record (or buffer, bounded,
    /// until the poller creates it) and feed the exfil-inversion detector;
    /// `DnsQuery` (wire 3020 + cache 3018) forward-populates `dns_cache`
    /// (strictly better than the reverse-PTR guess) and feeds DNS provenance,
    /// canary names, DGA and the DNS-exfil detector (#5). No-op if ETW is
    /// unavailable on this host.
    fn process_etw(&mut self) {
        let _span = crate::utils::perf::span("process_etw"); // TS_PERF=1 only
        let events = self.etw.drain();
        if events.is_empty() { return; }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        for ev in events {
            match ev {
                EtwEvent::FlowBytes { key, pid, tx_delta, rx_delta } => {
                    // P1: a remote-control tool's traffic, all its processes together.
                    // Loopback is the tool talking to itself (service ↔ window),
                    // counted on both sides — it would only blur the balance.
                    if let Some(tool) = self.remote_tool_of(pid, now) {
                        let own = crate::utils::net::normalize_ip(&key.remote_addr).parse::<std::net::IpAddr>()
                            .map_or(false, |a| a.is_loopback());
                        if !own { self.remote_meter.observe(tool, pid, tx_delta, rx_delta, now); }
                    }
                    // P9: bytes of programs on probation.
                    if self.probation.is_open() {
                        if let Some(i) = self.probation.watching(pid) { self.probation.add_bytes(i, tx_delta, rx_delta); }
                    }
                    // P4: only programs using the microphone / camera are metered.
                    if self.capture_pids.contains(&pid) {
                        self.capture_meter.observe(pid, tx_delta, now);
                    }
                    if let Some(&idx) = self.record_map.get(&key) {
                        if let Some(rec) = self.records.get_mut(idx) {
                            rec.tx_bytes += tx_delta;
                            rec.rx_bytes += rx_delta;
                            if let Some(f) = self.exfil.observe(&key, tx_delta, rx_delta, now) {
                                self.raise_exfil(f, now);
                            }
                            continue;
                        }
                    }
                    // Record doesn't exist yet (or was pruned) — buffer the
                    // delta so a soon-to-be-created record picks it up.
                    // Bounded: a flow that closes before the poller ever
                    // sees it would otherwise accumulate forever.
                    // UDP: etw.rs keys UDP flows like the sniffer (empty remote).
                    // A socket bound to the wildcard address is listed by the
                    // sniffer as 0.0.0.0 / :: rather than the concrete local IP
                    // ETW reports, so try that row too. Unmatched UDP is not
                    // buffered — it would only fill the map and force the clear()
                    // below, discarding genuine pending TCP byte counts.
                    if key.protocol == "UDP" {
                        // Wildcard binds: 0.0.0.0 for v4, "::" for v6 — and a
                        // dual-stack "::" socket also carries IPv4 traffic.
                        let wild: &[&str] = if key.local_addr.contains(':') { &["::"] } else { &["0.0.0.0", "::"] };
                        for w in wild {
                            let wildcard = ConnectionKey {
                                local_addr: (*w).to_string(), remote_addr: String::new(), remote_port: 0,
                                ..key.clone()
                            };
                            if let Some(&idx) = self.record_map.get(&wildcard) {
                                if let Some(rec) = self.records.get_mut(idx) {
                                    rec.tx_bytes += tx_delta;
                                    rec.rx_bytes += rx_delta;
                                }
                                break;
                            }
                        }
                        continue;
                    }
                    if self.etw_pending_bytes.len() > 2000 {
                        self.etw_pending_bytes.clear();
                    }
                    let e = self.etw_pending_bytes.entry(key).or_insert((0, 0));
                    e.0 += tx_delta;
                    e.1 += rx_delta;
                }
                EtwEvent::DnsQuery { pid, query, answers, status, cached } => {
                    for a in &answers {
                        // Answers mix addresses (v4 often as ::ffff:a.b.c.d) with
                        // CNAME entries ("type:  5 target"); key the cache the
                        // way the sniffer keys records, and skip non-addresses.
                        if let Some(ip) = crate::core::dns_provenance::parse_answer_ip(a) {
                            // Forward resolution is authoritative — overwrite
                            // any prior reverse-PTR guess for this IP.
                            self.dns_cache.insert(ip, query.clone());
                        }
                    }
                    // Who resolved it: the resolver cache makes this cheap for the
                    // handful of pids that do lookups. Placeholder names for exited
                    // or unreadable processes mean "unknown resolver".
                    let resolver_name = if pid > 4 {
                        let (n, _) = self.resolver.resolve(pid);
                        if crate::core::process_resolver::is_placeholder_name(&n) { String::new() } else { n }
                    } else {
                        String::new()
                    };
                    self.dns_prov.observe_dns(&query, &answers, pid, &resolver_name, now);
                    // Web-service abuse (D5): who looked up a thief-friendly service?
                    if !resolver_name.is_empty() && crate::core::webservice::match_service(&query).is_some() {
                        let path = if pid > 4 { self.resolver.resolve(pid).1 } else { String::new() };
                        let signed = if path.is_empty() { None } else {
                            match self.resolver.cached_signing(&path) {
                                Some((s, _)) => Some(s),
                                None => { self.file_intel.request(&path, false); None }
                            }
                        };
                        let fresh = self.fresh_download(&path, now);
                        let who = Looker { process: &resolver_name, path: &path, signed, fresh_download: fresh };
                        if let Some(f) = self.webservice.observe(&query, &who, now) {
                            self.raise_webservice(f, pid, &resolver_name, now);
                        }
                    }
                    // Canary names: any lookup — hit or miss, wire or cache — is
                    // the tripwire. Keyed per process so each one alerts once.
                    let known = !resolver_name.is_empty() && !resolver_name.eq_ignore_ascii_case("svchost.exe");
                    if let Some(name) = self.deception.canary_hit(&query, if known { pid } else { 0 }, now) {
                        let who = if known { format!("{} (pid {})", resolver_name, pid) }
                                  else { "a process the DNS service didn't identify".to_string() };
                        let what = if self.deception.canary_files_on() { "decoy files" } else { "canary names" };
                        let detail = format!(
                            "CANARY: {} looked up {} \u{2014} a decoy hostname planted by ThoughtSlayer that nothing legitimate uses; whatever did this read the {} and acted on them",
                            who, name, what);
                        self.emit_signal(SecuritySignal::new(
                            now, if known { pid } else { 0 },
                            if known { resolver_name.clone() } else { "dns".to_string() },
                            None, SignalKind::CanaryName, 90, detail));
                        self.push_toast(format!("\u{26A0} CANARY TRIPPED: {}", who), theme::COLOR_FOE, now);
                        sound::play_foe_alert();
                    }
                    // DGA: NXDOMAIN answers from the wire, per resolving process
                    // (an unknown resolver — svchost on older builds — pools as 0).
                    if !cached && status == crate::core::etw::DNS_STATUS_NXDOMAIN {
                        let key = if known { pid } else { 0 };
                        if let Some(f) = self.dga.observe_failure(key, &query, now) {
                            let who = if known { resolver_name.clone() } else { "an unidentified process".to_string() };
                            let detail = format!(
                                "DGA: {} failed to resolve {} different random-looking domains in 2 min ({} of {} look machine-generated, e.g. {}) \u{2014} the pattern of malware searching for its command server",
                                who, f.failed, f.generated, f.failed, f.samples.join(", "));
                            self.emit_signal(SecuritySignal::new(
                                now, key, if known { resolver_name.clone() } else { "dns".to_string() },
                                None, SignalKind::DgaBurst, 70, detail));
                        }
                    }
                    // Tunnel detection counts wire queries (3020) only, as before
                    // 3018 cache events were consumed — a cache hit repeats a
                    // query that was already counted.
                    if !cached {
                        if let Some(detail) = self.dns_exfil.observe(&query, now) {
                            self.emit_signal(SecuritySignal::new(
                                now, 0, "dns", None,
                                SignalKind::DnsExfil, 80, format!("DNS-EXFIL: {detail}"),
                            ));
                        }
                    }
                }
                // Connect/Disconnect: reserved for future short-lived-flow
                // synthesis (a flow the 500ms poller never saw). Not acted
                // on yet — the poller already tracks connection lifecycle
                // for everything it does see.
                EtwEvent::Connect { .. } | EtwEvent::Disconnect { .. } => {}
            }
        }
    }

    /// Assess connections queued for DNS provenance once ETW has had time to
    /// deliver their lookups. The first finding per process alerts; repeats
    /// within the cool-down only feed the signal bus (correlation, playbooks).
    fn process_dns_provenance(&mut self) {
        let _span = crate::utils::perf::span("process_dns_provenance"); // TS_PERF=1 only
        if self.dns_prov.pending_len() == 0 { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let resolver = &self.resolver;
        let findings = self.dns_prov.drain_due(
            now,
            ProcessResolver::process_start_unix,
            |path| resolver.cached_signing(path).map(|(signed, _)| signed),
        );
        for f in findings {
            let sig = SecuritySignal::new(now, f.pid, f.process, Some(f.ip),
                SignalKind::DirectIpEgress, f.severity, f.detail);
            match (f.kind, f.loud) {
                (FindingKind::DirectIp, true) | (FindingKind::ForeignResolver, true) => self.emit_signal(sig),
                _ => self.record_signal(sig),
            }
        }
    }

    // ── WFP kernel callout link (WFP_KERNEL_PLAN.md) ─────────────────
    /// Answer the kernel's outbound-connect decision requests. Each drained
    /// event is enriched from the poller's record (if one exists yet) into the
    /// pure `decide_verdict` policy, the verdict is sent back to release the
    /// pended connect, and a `KernelBlock` signal is recorded. In Observe mode
    /// (stealth default) nothing is blocked on the wire — known-bad is only
    /// *recorded* (via the quiet `record_signal` path); in Enforce mode a
    /// known-bad connect is blocked inline and alerted. No-op when the driver
    /// isn't loaded (`kernel.drain()` is always empty).
    fn process_kernel(&mut self) {
        let events = self.kernel.drain();
        if events.is_empty() {
            return;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        for ev in events {
            // Enrich from the poller's record when it already exists; otherwise
            // the connect is still Unknown → permit (blocking unknowns is both
            // noisy and *exposing*). The synced blocklist fast-path handles the
            // already-known-bad case inline in the kernel without an event.
            let (classification, ioc_bad, policy_block, proc_name) =
                if let Some(&idx) = self.record_map.get(&ev.key) {
                    let r = &self.records[idx];
                    (r.classification, r.intel_hit, r.policy_violation, r.process_name.clone())
                } else {
                    (Classification::Unknown, false, false, format!("pid {}", ev.pid))
                };

            let input = VerdictInput { classification, policy_block, ioc_bad };
            let decision = decide_verdict(self.kernel_mode, &input);

            // Release the pended connect with the on-wire verdict.
            self.kernel.submit_verdict(ev.req_id, decision.block_on_wire, false);

            if decision.intended_block {
                let remote = ev.key.remote_addr.clone();
                let (sev, verb): (u8, &str) = if decision.block_on_wire {
                    (85, "KERNEL-BLOCK")
                } else {
                    (60, "KERNEL-OBSERVE (would block)")
                };
                let detail = format!(
                    "{}: {} -> {}:{} ({})",
                    verb, proc_name, remote, ev.key.remote_port, decision.reason
                );
                let sig = SecuritySignal::new(
                    now, ev.pid, proc_name, Some(remote),
                    SignalKind::KernelBlock, sev, detail,
                );
                // Actual inline blocks alert (emit_signal); Observe-mode
                // "would-block" intel feeds the bus quietly (record_signal).
                if decision.block_on_wire {
                    self.emit_signal(sig);
                } else {
                    self.record_signal(sig);
                }
            }
        }
    }

    fn prune_closed(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        // Remove connections that have been in CLOSED/TIME_WAIT for > 30s.
        // One `retain` pass (was repeated O(n) `Vec::remove` calls).
        let stale = |rec: &ConnectionRecord| (rec.state == "CLOSED" || rec.state == "TIME_WAIT")
            && (now - rec.last_seen) > 30.0;
        if !self.records.iter().any(stale) { return; }
        self.records.retain(|r| !stale(r));
        self.records_gen = self.records_gen.wrapping_add(1);
        // Rebuild record_map
        self.record_map.clear();
        for (i, rec) in self.records.iter().enumerate() {
            self.record_map.insert(rec.key.clone(), i);
        }
    }

    // ── Zero-Trust policy workbench ────────────────────────────────

    fn policy_engine(&mut self) -> &mut ProcessPolicyEngine {
        if self.tracker.process_policy.is_none() {
            let path = self.data_dir.join("process_policies.json");
            self.tracker.process_policy = Some(Box::new(ProcessPolicyEngine::new(&path)));
        }
        self.tracker.process_policy.as_mut().expect("just ensured")
    }

    /// Public (policy-relevant) destinations `process` has used: live records
    /// plus the connection log. LAN/loopback never reach the policy engine
    /// (they classify Friend earlier), so they are excluded.
    fn zt_observed(&self, process: &str) -> Vec<(String, u16)> {
        let want = process.to_lowercase();
        let mut seen = std::collections::HashSet::new();
        let mut out = Vec::new();
        let mut add = |ip: &str, port: u16| {
            if ip.is_empty() || crate::utils::net::is_local_ip(ip) { return; }
            if seen.insert((ip.to_string(), port)) { out.push((ip.to_string(), port)); }
        };
        for r in &self.records {
            if r.key.protocol != "UDP" && r.pid > 4 && r.process_name.to_lowercase() == want {
                add(&r.key.remote_addr, r.key.remote_port);
            }
        }
        for e in self.conn_log.entries() {
            if e.protocol != "UDP" && e.pid > 4 && e.process_name.to_lowercase() == want {
                add(&e.remote_addr, e.remote_port);
            }
        }
        out
    }

    /// Re-check `process`'s live rows against its (edited) policy so the table
    /// reflects the change immediately. Enforcement itself (kick + block)
    /// applies to NEW connections. A row flagged as a policy violation got FOE
    /// purely from the policy step (first match wins; the later upgrades only
    /// run on non-FOE verdicts), so clearing it falls back to the pipeline.
    fn reevaluate_policy(&mut self, process: &str) {
        let want = process.to_lowercase();
        let Some(eng) = self.tracker.process_policy.as_ref() else { return };
        let checks: Vec<(usize, bool)> = self.records.iter().enumerate()
            .filter(|(_, r)| r.process_name.to_lowercase() == want && r.key.protocol != "UDP"
                && !r.key.remote_addr.is_empty() && !crate::utils::net::is_local_ip(&r.key.remote_addr))
            .map(|(i, r)| (i, eng.check(&r.process_name, &r.key.remote_addr, r.key.remote_port).is_some()))
            .collect();
        let mut changed = false;
        for (i, viol) in checks {
            if self.records[i].policy_violation == viol { continue; }
            changed = true;
            if viol {
                let r = &mut self.records[i];
                r.policy_violation = true;
                r.classification = Classification::Foe;
            } else {
                let (ip, name, port) = {
                    let r = &self.records[i];
                    (r.key.remote_addr.clone(), r.process_name.clone(), r.key.remote_port)
                };
                let host = self.host_behind(&ip);
                let cr = self.tracker.classify_ext_host(&ip, &name, port, host.as_deref());
                let r = &mut self.records[i];
                r.policy_violation = false;
                // A LOLBin verdict decided after its lookup settled stays decided.
                if !(cr.reason.starts_with(LOLBIN_PENDING_PREFIX) && r.verdict_reason.starts_with("lolbin:")) {
                    r.classification = cr.classification;
                }
            }
        }
        if changed { self.records_gen = self.records_gen.wrapping_add(1); }
    }

    /// "Allow this destination for this app" (connection context menu).
    /// Returns (anything changed, a new policy was created).
    fn zt_allow(&mut self, process: &str, ip: &str, port: u16) -> (bool, bool) {
        // Only constrain ports if the policy already does: an empty port list
        // means "any port", and adding one would silently restrict every other
        // allowed destination to that port.
        let port_opt = self.tracker.process_policy.as_ref()
            .and_then(|e| e.get(process))
            .filter(|p| !p.allowed_ports.is_empty())
            .map(|_| port);
        let created = self.tracker.process_policy.as_ref().map_or(true, |e| e.get(process).is_none());
        let changed = self.policy_engine().allow(process, Some(ip), port_opt);
        let msg = if !changed {
            format!("Zero-Trust: {} already allowed for {}", ip, process)
        } else if created {
            format!("Zero-Trust: created MONITOR policy for {} allowing {} (see POLICY tab)", process, ip)
        } else {
            format!("Zero-Trust: {} allowed for {}{}", ip, process,
                port_opt.map(|p| format!(" (port {})", p)).unwrap_or_default())
        };
        self.alerts.push(msg, AlertTag::Policy);
        self.reevaluate_policy(process);
        (changed, created)
    }

    fn show_policy_tab(&mut self, ui: &mut egui::Ui) {
        use crate::core::process_policy::{LearnScope, PolicyMode};
        use crate::ui::grid::{self, DataGrid, GridColumn};

        enum PolAct { Learn(String, LearnScope), Mode(String, PolicyMode), Clear(String), Remove(String) }
        let mut act: Option<PolAct> = None;

        let policies = self.policy_engine().list();
        let managed: std::collections::HashSet<String> = policies.iter().map(|(n, _)| n.clone()).collect();

        // Live per-process stats over public TCP peers.
        struct Live { conns: usize, viol: usize, dests: std::collections::HashSet<String>,
                      ports: std::collections::HashSet<u16>, path: String, name: String }
        let mut live: HashMap<String, Live> = HashMap::new();
        for r in &self.records {
            // PID 0 ("System Idle" — the kernel parks TIME_WAIT sockets there)
            // and PID 4 ("System") are not apps: a per-app policy is meaningless.
            if r.key.protocol == "UDP" || r.key.remote_addr.is_empty() || r.pid <= 4
                || crate::utils::net::is_local_ip(&r.key.remote_addr)
                || r.process_name.is_empty() || r.process_name.starts_with('<') { continue; }
            let e = live.entry(r.process_name.to_lowercase()).or_insert_with(|| Live {
                conns: 0, viol: 0, dests: Default::default(), ports: Default::default(),
                path: r.process_path.clone(), name: r.process_name.clone() });
            e.conns += 1;
            if r.policy_violation { e.viol += 1; }
            e.dests.insert(r.key.remote_addr.clone());
            e.ports.insert(r.key.remote_port);
        }

        let enforcing = policies.iter().filter(|(_, p)| p.mode == PolicyMode::Enforce).count();
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} polic(ies) \u{2022} {} enforcing", policies.len(), enforcing))
                .monospace().size(theme::FS_SM).color(theme::P_PHOSPHOR));
            ui.label(egui::RichText::new(
                "per-app egress allowlists \u{2014} learn in MONITOR, then ENFORCE (default-deny, per-app firewall rule + kick). Right-click rows.")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        });
        if !self.is_elevated {
            ui.label(egui::RichText::new("\u{26A0} not elevated \u{2014} ENFORCE can flag violations but cannot kick or firewall them")
                .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(255, 190, 80)));
        }
        ui.add_space(2.0);

        let avail_h = ui.available_height();
        let top_h = if policies.is_empty() { 44.0 } else { (avail_h * 0.52).clamp(80.0, avail_h - 90.0).max(60.0) };
        let w = ui.available_width();
        let fs = theme::FS_SM + 0.5;
        let dim = egui::Color32::from_rgb(140, 138, 128);

        // ── Section 1: policies ────────────────────────────────────
        ui.allocate_ui(egui::vec2(w, top_h), |ui| {
            if policies.is_empty() {
                ui.label(egui::RichText::new(
                    "No policies yet. Right-click a process below \u{2192} \"Create policy\" (learns its allowlist from history, starts in MONITOR), or right-click any connection \u{2192} \"Zero-Trust: allow\u{2026}\".")
                    .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                return;
            }
            let cols = [
                GridColumn::new("Process", 150.0, 1.2),
                GridColumn::new("Mode", 96.0, 0.0),
                GridColumn::new("Allowed nets", 90.0, 0.0).right(),
                GridColumn::new("Allowed ports", 150.0, 1.0),
                GridColumn::new("Live", 56.0, 0.0).right(),
                GridColumn::new("Outside", 70.0, 0.0).right()
                    .tip("Live connections outside the allowlist (flagged in MONITOR, blocked in ENFORCE)"),
            ];
            let heights = vec![24.0_f32; policies.len()];
            DataGrid::new("policy_grid", &cols).show(ui, &heights,
                |i| { use std::hash::{Hash, Hasher};
                      let mut h = std::collections::hash_map::DefaultHasher::new();
                      policies[i].0.hash(&mut h); h.finish() },
                |ui, row| {
                    let (name, pol) = &policies[row.idx];
                    let p = ui.painter().clone();
                    let enforce = pol.mode == PolicyMode::Enforce;
                    let base = if row.idx % 2 == 1 { egui::Color32::from_rgb(12, 12, 9) } else { egui::Color32::from_rgb(7, 7, 5) };
                    let accent = if enforce { egui::Color32::from_rgb(90, 210, 130) } else { egui::Color32::from_rgb(110, 98, 52) };
                    grid::row_background(&p, row, base, accent, false);
                    let lv = live.get(name);
                    let shown = lv.map(|l| l.name.clone()).unwrap_or_else(|| name.clone());
                    grid::cell_text(&p, row.cell(0), &shown, theme::COLOR_TEXT, fs, false, false);
                    let c = row.cell(1);
                    let (txt, fg, bg) = if enforce {
                        ("ENFORCE", egui::Color32::from_rgb(20, 20, 14), egui::Color32::from_rgb(110, 220, 150))
                    } else {
                        ("MONITOR", egui::Color32::from_rgb(225, 190, 110), egui::Color32::from_rgb(52, 42, 16))
                    };
                    grid::cell_pill(&p, c, c.left() + grid::CELL_PAD, txt, fg, bg);
                    grid::cell_text(&p, row.cell(2), &pol.allowed_cidrs.len().to_string(), dim, fs, true, false);
                    let mut ports: Vec<u16> = pol.allowed_ports.iter().copied().collect();
                    ports.sort_unstable();
                    let ports_s = if ports.is_empty() { "any".to_string() }
                        else { ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ") };
                    grid::cell_text(&p, row.cell(3), &ports_s, dim, fs, false, false);
                    grid::cell_text(&p, row.cell(4), &lv.map_or(0, |l| l.conns).to_string(), dim, fs, true, false);
                    let viol = lv.map_or(0, |l| l.viol);
                    grid::cell_text(&p, row.cell(5), &viol.to_string(),
                        if viol > 0 { theme::COLOR_FOE } else { dim }, fs, true, false);

                    // Mode pill toggles (ENFORCE asks for confirmation first).
                    if row.resp.clicked() && row.resp.interact_pointer_pos().map_or(false, |pos| c.contains(pos)) {
                        act = Some(PolAct::Mode(name.clone(), if enforce { PolicyMode::Monitor } else { PolicyMode::Enforce }));
                    }
                    let tip_nets = if pol.allowed_cidrs.is_empty() {
                        if enforce { "(empty \u{2014} ALL external egress denied)".to_string() } else { "(empty \u{2014} any destination)".to_string() }
                    } else { pol.allowed_cidrs.iter().take(24).cloned().collect::<Vec<_>>().join("\n") };
                    let more = pol.allowed_cidrs.len().saturating_sub(24);
                    let resp = row.resp.clone().on_hover_text(format!("{}\nallowed nets:\n{}{}",
                        shown, tip_nets, if more > 0 { format!("\n\u{2026} +{} more", more) } else { String::new() }));
                    resp.context_menu(|ui| {
                        ui.label(egui::RichText::new(&shown).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                        ui.separator();
                        if ui.button("Learn from history (exact IPs)").clicked() { act = Some(PolAct::Learn(name.clone(), LearnScope::Exact)); ui.close_menu(); }
                        if ui.button("Learn from history (/24 networks)").clicked() { act = Some(PolAct::Learn(name.clone(), LearnScope::Network)); ui.close_menu(); }
                        ui.separator();
                        if enforce {
                            if ui.button("Switch to MONITOR").clicked() { act = Some(PolAct::Mode(name.clone(), PolicyMode::Monitor)); ui.close_menu(); }
                        } else if ui.button("\u{1F6E1} Switch to ENFORCE\u{2026}").clicked() {
                            act = Some(PolAct::Mode(name.clone(), PolicyMode::Enforce)); ui.close_menu();
                        }
                        ui.separator();
                        if ui.button("Clear allowlist").clicked() { act = Some(PolAct::Clear(name.clone())); ui.close_menu(); }
                        if ui.button("Remove policy").clicked() { act = Some(PolAct::Remove(name.clone())); ui.close_menu(); }
                    });
                });
        });

        // ── Section 2: unmanaged processes ────────────────────────
        ui.add_space(6.0);
        let mut cands: Vec<&Live> = live.iter().filter(|(k, _)| !managed.contains(*k)).map(|(_, v)| v).collect();
        cands.sort_by(|a, b| b.conns.cmp(&a.conns).then(a.name.cmp(&b.name)));
        ui.label(egui::RichText::new(format!(
            "UNMANAGED \u{2014} {} process(es) with external connections \u{2022} right-click \u{2192} Create policy", cands.len()))
            .monospace().size(theme::FS_SM).color(egui::Color32::from_rgb(170, 160, 120)));
        ui.add_space(2.0);
        if cands.is_empty() {
            ui.label(egui::RichText::new("Every process with external traffic has a policy.")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        } else {
            let cols = [
                GridColumn::new("Process", 150.0, 1.0),
                GridColumn::new("Live", 56.0, 0.0).right(),
                GridColumn::new("Destinations", 100.0, 0.0).right(),
                GridColumn::new("Ports", 120.0, 0.6),
                GridColumn::new("Path", 160.0, 2.0),
            ];
            let heights = vec![24.0_f32; cands.len()];
            DataGrid::new("policy_cands", &cols).show(ui, &heights,
                |i| { use std::hash::{Hash, Hasher};
                      let mut h = std::collections::hash_map::DefaultHasher::new();
                      cands[i].name.to_lowercase().hash(&mut h); h.finish() },
                |ui, row| {
                    let l = cands[row.idx];
                    let p = ui.painter().clone();
                    let base = if row.idx % 2 == 1 { egui::Color32::from_rgb(12, 12, 9) } else { egui::Color32::from_rgb(7, 7, 5) };
                    grid::row_background(&p, row, base, egui::Color32::from_rgb(60, 56, 40), false);
                    grid::cell_text(&p, row.cell(0), &l.name, theme::COLOR_TEXT, fs, false, false);
                    grid::cell_text(&p, row.cell(1), &l.conns.to_string(), dim, fs, true, false);
                    grid::cell_text(&p, row.cell(2), &l.dests.len().to_string(), dim, fs, true, false);
                    let mut ports: Vec<u16> = l.ports.iter().copied().collect();
                    ports.sort_unstable();
                    let ports_s = ports.iter().take(10).map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                    grid::cell_text(&p, row.cell(3), &ports_s, dim, fs, false, false);
                    grid::cell_text(&p, row.cell(4), &l.path, theme::COLOR_TEXT_DIM, fs, false, false);
                    let key = l.name.to_lowercase();
                    row.resp.context_menu(|ui| {
                        ui.label(egui::RichText::new(&l.name).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                        ui.separator();
                        if ui.button("Create policy \u{2014} learn exact IPs (MONITOR)").clicked() {
                            act = Some(PolAct::Learn(key.clone(), LearnScope::Exact)); ui.close_menu();
                        }
                        if ui.button("Create policy \u{2014} learn /24 networks (MONITOR)").clicked() {
                            act = Some(PolAct::Learn(key.clone(), LearnScope::Network)); ui.close_menu();
                        }
                    });
                });
        }

        // ── Apply ─────────────────────────────────────────────────
        match act {
            Some(PolAct::Learn(name, scope)) => {
                let obs = self.zt_observed(&name);
                let (nc, np) = self.policy_engine().learn(&name, &obs, scope);
                self.alerts.push(format!(
                    "Zero-Trust: learned {} net(s) + {} port(s) for {} from {} observed destination(s) (mode unchanged)",
                    nc, np, name, obs.len()), AlertTag::Policy);
                self.reevaluate_policy(&name);
            }
            Some(PolAct::Mode(name, PolicyMode::Enforce)) => { self.zt_confirm = Some(name); }
            Some(PolAct::Mode(name, mode)) => {
                if self.policy_engine().set_mode(&name, mode) {
                    self.alerts.push(format!("Zero-Trust: {} back to MONITOR", name), AlertTag::Policy);
                    self.reevaluate_policy(&name);
                }
            }
            Some(PolAct::Clear(name)) => {
                self.policy_engine().clear_allowlist(&name);
                self.alerts.push(format!("Zero-Trust: allowlist cleared for {}", name), AlertTag::Policy);
                self.reevaluate_policy(&name);
            }
            Some(PolAct::Remove(name)) => {
                self.policy_engine().remove(&name);
                self.alerts.push(format!("Zero-Trust: policy removed for {}", name), AlertTag::Policy);
                self.reevaluate_policy(&name);
            }
            None => {}
        }
    }

    /// Confirmation dialogs for the two consequential policy actions:
    /// switching a process to ENFORCE, and removing every firewall rule.
    fn show_policy_dialogs(&mut self, ctx: &egui::Context) {
        use crate::core::process_policy::PolicyMode;
        let frame = |stroke: egui::Color32| egui::Frame::window(&ctx.style())
            .fill(egui::Color32::from_rgb(16, 16, 12))
            .stroke(egui::Stroke::new(1.5_f32, stroke))
            .inner_margin(egui::Margin::same(16.0));

        if let Some(name) = self.zt_confirm.clone() {
            let (nets, ports) = self.tracker.process_policy.as_ref().and_then(|e| e.get(&name))
                .map(|p| (p.allowed_cidrs.len(), p.allowed_ports.len())).unwrap_or((0, 0));
            let (live_n, outside_n) = {
                let eng = self.tracker.process_policy.as_ref();
                let want = name.to_lowercase();
                let mut live_n = 0; let mut out_n = 0;
                for r in &self.records {
                    if r.process_name.to_lowercase() != want || r.key.protocol == "UDP"
                        || r.key.remote_addr.is_empty() || crate::utils::net::is_local_ip(&r.key.remote_addr) { continue; }
                    live_n += 1;
                    if !eng.map_or(false, |e| e.allows_under_enforce(&name, &r.key.remote_addr, r.key.remote_port)) { out_n += 1; }
                }
                (live_n, out_n)
            };
            let mut go = false; let mut cancel = false;
            egui::Window::new("ENFORCE ZERO-TRUST")
                .id(egui::Id::new("zt_confirm_dlg"))
                .title_bar(false).movable(false).resizable(false).collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .frame(frame(egui::Color32::from_rgb(90, 200, 130)))
                .show(ctx, |ui| {
                    ui.set_max_width(460.0);
                    ui.label(egui::RichText::new(format!("\u{1F6E1} ENFORCE Zero-Trust for {}?", name))
                        .monospace().size(12.5).color(egui::Color32::from_rgb(120, 220, 150)).strong());
                    ui.add_space(6.0);
                    let allow = if nets == 0 && ports == 0 {
                        "Its allowlist is EMPTY \u{2014} ALL external egress from this app will be denied.".to_string()
                    } else {
                        format!("Allowed: {} network(s), {} port constraint(s) (none = any port).", nets,
                            if ports == 0 { "no".to_string() } else { ports.to_string() })
                    };
                    for line in [
                        allow,
                        format!("Right now {} of its {} live external connection(s) fall OUTSIDE the allowlist.", outside_n, live_n),
                        "New connections outside it will be kicked and firewalled for THIS app only (per-app rule).".to_string(),
                        "Existing connections are re-flagged, not killed.".to_string(),
                    ] {
                        ui.label(egui::RichText::new(line).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    }
                    if !self.is_elevated {
                        ui.label(egui::RichText::new("\u{26A0} Not elevated: violations will be flagged but cannot be blocked.")
                            .monospace().size(theme::FS_SM).color(egui::Color32::from_rgb(255, 190, 80)));
                    }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(egui::RichText::new("ENFORCE").monospace().size(theme::FS_SM)
                            .color(egui::Color32::from_rgb(20, 20, 14)))
                            .fill(egui::Color32::from_rgb(110, 220, 150))).clicked() { go = true; }
                        ui.add_space(8.0);
                        if ui.button(egui::RichText::new("CANCEL").monospace().size(theme::FS_SM)).clicked() { cancel = true; }
                    });
                });
            if go {
                self.zt_confirm = None;
                if self.policy_engine().set_mode(&name, PolicyMode::Enforce) {
                    self.alerts.push(format!(
                        "Zero-Trust: {} now ENFORCING ({} net(s) allowed; {} live connection(s) outside re-flagged)",
                        name, nets, outside_n), AlertTag::Policy);
                    self.reevaluate_policy(&name);
                }
            } else if cancel {
                self.zt_confirm = None;
            }
        }

        if self.fw_clear_all_confirm {
            let n = self.blocked_rules.len();
            let mut go = false; let mut cancel = false;
            egui::Window::new("REMOVE ALL RULES")
                .id(egui::Id::new("fw_clear_all_dlg"))
                .title_bar(false).movable(false).resizable(false).collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .frame(frame(egui::Color32::from_rgb(180, 55, 55)))
                .show(ctx, |ui| {
                    ui.set_min_width(320.0);
                    ui.label(egui::RichText::new("\u{26A0} REMOVE ALL THOUGHTSLAYER FIREWALL RULES?")
                        .monospace().size(12.5).color(egui::Color32::from_rgb(230, 90, 80)).strong());
                    ui.add_space(6.0);
                    ui.label(egui::RichText::new(format!(
                        "Deletes all {} ThoughtSlayer_* rule(s) \u{2014} manual, SOAR, tripwire and Zero-Trust blocks. Other firewall rules are untouched.", n))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(egui::RichText::new("REMOVE ALL").monospace().size(theme::FS_SM)
                            .color(egui::Color32::from_rgb(230, 90, 80)))
                            .fill(egui::Color32::from_rgb(35, 12, 12))).clicked() { go = true; }
                        ui.add_space(8.0);
                        if ui.button(egui::RichText::new("CANCEL").monospace().size(theme::FS_SM)).clicked() { cancel = true; }
                    });
                });
            if go {
                self.fw_clear_all_confirm = false;
                self.fw_worker.submit_clear_all(FwOrigin::RuleViewer);
            } else if cancel {
                self.fw_clear_all_confirm = false;
            }
        }
    }

    // ── LAN device roster (ROADMAP.md #9) ───────────────────────────
    /// Render the passive LAN asset inventory — every MAC seen on the local
    /// subnet's ARP/NDP neighbor table, with vendor, first/last-seen, and a
    /// trust toggle. Newest-last-seen first.
    fn show_devices_tab(&mut self, ui: &mut egui::Ui) {
        let devices: Vec<(String, String, String, String, f64, f64, bool, bool)> = self.lan.devices()
            .iter().map(|d| (
                d.mac.clone(), d.ip.clone(), d.vendor.clone(), d.label.clone(),
                d.first_seen, d.last_seen, d.trusted, d.randomized,
            )).collect();

        if devices.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.label(egui::RichText::new("NO DEVICES SEEN YET")
                    .monospace().size(12.0).color(theme::COLOR_TEXT_DIM));
                ui.add_space(4.0);
                ui.label(egui::RichText::new(
                    "Devices are discovered passively from the OS ARP/NDP neighbor table\n\
                     (polled every ~45s) — only hosts this machine has recently talked to appear.")
                    .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} known device(s)", devices.len()))
                .monospace().size(theme::FS_SM).color(theme::P_PHOSPHOR));
            let trusted_n = devices.iter().filter(|d| d.6).count();
            ui.label(egui::RichText::new(format!("{} trusted \u{2022} passive ARP/NDP discovery \u{2014} not a full subnet scan \u{2022} click TRUST to toggle", trusted_n))
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        });
        ui.add_space(2.0);

        use crate::ui::grid::{self, DataGrid, GridColumn};
        let cols = [
            GridColumn::new("MAC", 150.0, 0.4),
            GridColumn::new("IP", 150.0, 0.8),
            GridColumn::new("Vendor / label", 180.0, 2.0),
            GridColumn::new("First seen", 110.0, 0.0),
            GridColumn::new("Last seen", 110.0, 0.0),
            GridColumn::new("Trust", 120.0, 0.0),
        ];
        let heights = vec![24.0_f32; devices.len()];
        let mut toggle_trust: Option<(String, bool)> = None;
        let fs = theme::FS_SM + 0.5;
        DataGrid::new("devices_grid_v2", &cols).show(ui, &heights,
            |i| { use std::hash::{Hash, Hasher};
                  let mut h = std::collections::hash_map::DefaultHasher::new();
                  devices[i].0.hash(&mut h); h.finish() },
            |ui, row| {
                let (mac, ip, vendor, label, first_seen, last_seen, trusted, randomized) = &devices[row.idx];
                let p = ui.painter().clone();
                let base = if row.idx % 2 == 1 { egui::Color32::from_rgb(12, 12, 9) } else { egui::Color32::from_rgb(7, 7, 5) };
                let accent = if *trusted { egui::Color32::from_rgb(80, 190, 100) } else { egui::Color32::from_rgb(90, 82, 46) };
                grid::row_background(&p, row, base, accent, false);
                grid::cell_text(&p, row.cell(0), mac, theme::COLOR_TEXT, fs, false, false);
                grid::cell_text(&p, row.cell(1), ip, theme::COLOR_TEXT, fs, false, false);
                let vendor_txt = if *randomized {
                    "(randomized MAC)".to_string()
                } else if !label.is_empty() {
                    format!("{} \u{2014} {}", vendor, label)
                } else {
                    vendor.clone()
                };
                let vendor_col = if *randomized || vendor == "unknown" { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT };
                grid::cell_text(&p, row.cell(2), &vendor_txt, vendor_col, fs, false, false);
                let dim = egui::Color32::from_rgb(140, 138, 128);
                grid::cell_text(&p, row.cell(3), &fmt_when(*first_seen), dim, fs, false, false);
                grid::cell_text(&p, row.cell(4), &fmt_when(*last_seen), dim, fs, false, false);
                let c = row.cell(5);
                let (txt, fg, bg) = if *trusted {
                    ("\u{2714} TRUSTED", theme::COLOR_FRIEND, egui::Color32::from_rgb(22, 52, 26))
                } else {
                    ("UNRECOGNIZED", egui::Color32::from_rgb(225, 190, 110), egui::Color32::from_rgb(52, 42, 16))
                };
                grid::cell_pill(&p, c, c.left() + grid::CELL_PAD, txt, fg, bg);
                let on_pill = row.resp.interact_pointer_pos().map_or(false, |pos| c.contains(pos));
                if row.resp.clicked() && on_pill {
                    toggle_trust = Some((mac.clone(), !*trusted));
                }
                row.resp.context_menu(|ui| {
                    ui.label(egui::RichText::new(mac.as_str()).monospace().size(theme::FS_SM)
                        .color(theme::COLOR_GOLD_BRIGHT));
                    ui.separator();
                    let t = if *trusted { "Mark UNRECOGNIZED" } else { "\u{2714} Mark TRUSTED" };
                    if ui.button(t).clicked() { toggle_trust = Some((mac.clone(), !*trusted)); ui.close_menu(); }
                    if ui.button("Copy MAC").clicked() { ui.ctx().copy_text(mac.clone()); ui.close_menu(); }
                    if ui.button("Copy IP").clicked() { ui.ctx().copy_text(ip.clone()); ui.close_menu(); }
                });
            });

        if let Some((mac, trusted)) = toggle_trust {
            self.lan.set_trusted(&mac, trusted);
        }
    }

    // ── Active deception — honeyport tripwires ─────────────────────
    /// Drain any inbound hits on decoy ports and raise high-confidence tripwire
    /// signals. Nothing legitimate ever connects to a decoy, so a hit is a near
    /// zero-false-positive intrusion / scan indicator.
    fn process_deception(&mut self) {
        let hits = self.deception.drain();
        if hits.is_empty() {
            return;
        }
        let auto_block = self.deception.auto_block();
        for hit in hits {
            // `hit.ts` is unix time (from the listener thread) — the same base
            // process_sniffer uses for alerts/timeline/toasts, so markers line up.
            let detail = format!(
                "TRIPWIRE: {}:{} probed decoy port {} \u{2014} no legitimate service exists there",
                hit.source_ip, hit.source_port, hit.decoy_port,
            );
            self.emit_signal(SecuritySignal::new(
                hit.ts, 0, "deception", Some(hit.source_ip.clone()),
                SignalKind::Tripwire, 90, detail,
            ));
            self.push_toast(
                format!("\u{26A0} TRIPWIRE {} \u{2192} :{}", hit.source_ip, hit.decoy_port),
                theme::COLOR_FOE, hit.ts,
            );
            if auto_block && self.is_elevated {
                // netsh runs on the FirewallWorker; the alert follows on completion.
                self.queue_block(&hit.source_ip, None, FwOrigin::Tripwire);
            }
        }
    }

    /// Arm / disarm the deception honeyports at runtime (persists the choice).
    fn toggle_deception(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let new_state = !self.deception.is_enabled();
        self.deception.set_enabled(new_state);
        if new_state {
            let bound = self.deception.bound_ports().len();
            let requested = self.deception.requested_count();
            self.push_threat_alert(
                now,
                format!("DECEPTION ARMED \u{2014} {}/{} honeyport(s) listening: {:?}",
                    bound, requested, self.deception.bound_ports()),
                AlertTag::Info,
            );
            if bound < requested {
                self.alerts.push(
                    "Some decoy ports were already in use and were skipped (see DECOY count)",
                    AlertTag::Warn,
                );
            }
        } else {
            self.push_threat_alert(now, "DECEPTION DISARMED \u{2014} honeyports closed (canary names stay watched)", AlertTag::Info);
        }
        // What arming/disarming did with canary names and decoy files.
        for m in self.deception.take_canary_log() {
            self.push_threat_alert(now, m, AlertTag::Info);
        }
    }

    // ── Process sniffer updates ────────────────────────────────────

    fn process_sniffer(&mut self) {
        let _span = crate::utils::perf::span("process_sniffer"); // TS_PERF=1 only
        let diffs = self.sniffer.drain();
        if diffs.is_empty() { return; }
        self.records_gen = self.records_gen.wrapping_add(1);
        // The newest listener set (only sent when it changed).
        if let Some(l) = diffs.iter().rev().find_map(|d| d.listeners.clone()) {
            self.set_listeners(l);
        }

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        for diff in diffs {
            // New connections
            for sc in &diff.new {
                // Skip the sentinel's own deception honeyport sockets (the
                // LISTENING decoy or a transient accept socket) so it never
                // classifies or alerts on its own traps.
                if self.deception.is_own_decoy(sc.pid, sc.key.local_port) {
                    continue;
                }
                self.total_seen += 1;
                // A PID no service snapshot covered yet → one refresh (rate-limited).
                self.services.observe(sc.pid, now);

                // ── UDP endpoints: connectionless, no remote peer ──────────
                // There is nothing to geolocate or classify by IP, so skip all
                // the threat analysis (geo / honeypot / scan / rules) and just
                // record the endpoint so the operator can see which processes
                // hold UDP sockets. State "UDP" distinguishes them in the table.
                if sc.key.protocol == "UDP" {
                    let (proc_name, proc_path) = self.resolver.resolve(sc.pid);
                    let (proc_signed, proc_signer, sig_pending) = self.signing_or_queue(&proc_path);
                    let record = ConnectionRecord {
                        key:                 sc.key.clone(),
                        pid:                 sc.pid,
                        state:               sc.state.clone(),
                        classification:      Classification::Unknown,
                        process_name:        proc_name.clone(),
                        process_path:        proc_path,
                        parent_process_name: self.resolver.resolve_parent_name(sc.pid),
                        geo:                 crate::core::models::GeoInfo::default(),
                        first_seen:          sc.first_seen,
                        last_seen:           sc.last_seen,
                        blocked:             false,
                        honeypot_suspect:    false,
                        intel_hit:           false,
                        policy_violation:    false,
                        signed:              proc_signed,
                        signer:              proc_signer,
                        sig_pending,
                        spawn_chain:         self.resolver.resolve_spawn_chain(sc.pid),
                        tx_bytes:            0,
                        rx_bytes:            0,
                        inbound:             false,
                        verdict_reason:      String::new(),
                        habit:               Habit::Untrained,
                        evidence:            Default::default(),
                        intent:              Default::default(),
                    };
                    let e = self.proc_timeline.entry(proc_name.clone())
                        .or_insert((sc.first_seen, sc.first_seen));
                    if sc.first_seen < e.0 { e.0 = sc.first_seen; }
                    if sc.last_seen  > e.1 { e.1 = sc.last_seen;  }
                    self.conn_log.add(&sc.key, sc.pid, &sc.state, &proc_name, Classification::Unknown);
                    let idx = match self.record_map.get(&sc.key) {
                        Some(&old) if old < self.records.len() => { self.records[old] = record; old }
                        _ => { self.records.push(record); self.records.len() - 1 }
                    };
                    self.record_map.insert(sc.key.clone(), idx);
                    self.apply_pending_etw_bytes(&sc.key, idx);
                    self.assess_record(idx, now);
                    continue;
                }

                let (proc_name, proc_path) = self.resolver.resolve(sc.pid);
                let parent_name  = self.resolver.resolve_parent_name(sc.pid);
                let spawn_chain  = self.resolver.resolve_spawn_chain(sc.pid);
                // Cached verdict, or queue first-sight verification on the
                // FileIntelWorker (provisionally "signed" so nothing is flagged
                // before the real answer; `apply_file_verdict` re-checks).
                let (proc_signed, proc_signer, sig_pending) = self.signing_or_queue(&proc_path);
                let geo = self.geo.lookup(&sc.key.remote_addr);

                // Reverse-DNS (F1) — only for public IPs not already resolved.
                // is_local_ip (not just is_private_ip): loopback, link-local and
                // other reserved ranges have no public PTR either.
                if !crate::utils::net::is_local_ip(&sc.key.remote_addr)
                    && !self.dns_cache.contains_key(&sc.key.remote_addr)
                {
                    self.dns.request(&sc.key.remote_addr);
                }

                // Sparkline — count new connection for this process
                *self.conn_tick_counts.entry(proc_name.clone()).or_insert(0) += 1;

                // Feed honeypot detector, then check for newly-crossed thresholds.
                // Results are collected into an owned tuple before releasing the borrow
                // so we can mutably access self.alerts / push_toast afterward.
                // Loopback / LAN / reserved peers are never fed: local dev
                // services (3306, 6379, 9200…) or a router's admin ports easily
                // crossed the honeypot threshold and raised a HONEYPOT alarm —
                // and a playbook could then firewall the gateway or 127.0.0.1.
                let honeypot_alert: Option<(String, bool, bool)> =
                    if crate::utils::net::is_local_ip(&sc.key.remote_addr) {
                        None
                    } else if let Some(ref mut hp) = self.tracker.honeypot {
                        hp.feed(
                            &sc.key.remote_addr,
                            sc.key.remote_port,
                            &proc_name,
                            &geo,
                            now,
                            self.tracker.threat_intel.as_deref(),
                        );
                        if let Some(score) = hp.check_alert(&sc.key.remote_addr) {
                            let (ns, nh) = hp.is_newly_flagged(&sc.key.remote_addr, &score);
                            if ns || nh { Some((score.summary, ns, nh)) } else { None }
                        } else {
                            None
                        }
                    } else {
                        None
                    };

                if let Some((summary, newly_suspicious, newly_honeypot)) = honeypot_alert {
                    if newly_honeypot {
                        let msg = format!("\u{2620} HONEYPOT: {} \u{2014} {}", sc.key.remote_addr, summary);
                        self.push_threat_alert(now, msg, AlertTag::Honeypot);
                        sound::play_honeypot_alarm();
                        self.push_toast(
                            format!("\u{2620} HONEYPOT: {}", sc.key.remote_addr),
                            theme::COLOR_FOE, now,
                        );
                        // Beaconing (periodic C2 cadence) is the stronger signal.
                        let kind = if summary.to_lowercase().contains("beacon") {
                            SignalKind::Beaconing
                        } else {
                            SignalKind::HoneypotFlag
                        };
                        let sev = if matches!(kind, SignalKind::Beaconing) { 75 } else { 70 };
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            kind, sev, format!("HONEYPOT: {} \u{2014} {}", sc.key.remote_addr, summary),
                        ));
                    } else if newly_suspicious {
                        let msg = format!("\u{26A1} SUSPECT (honeypot): {} \u{2014} {}", sc.key.remote_addr, summary);
                        self.push_threat_alert(now, msg, AlertTag::Warn);
                        self.push_toast(
                            format!("\u{2753} SUSPECT: {}", sc.key.remote_addr),
                            theme::COLOR_UNKNOWN, now,
                        );
                    }
                }

                // Port-scan / sweep detection. Loopback peers are skipped: a local
                // process talking to several local services (dev servers, IDE
                // helpers, this app's own tooling) is IPC, not a scan — it raised
                // "FOE ⚡ SWEEP on 127.0.0.1" alarms.
                let loopback = {
                    let n = crate::utils::net::normalize_ip(&sc.key.remote_addr);
                    n.parse::<std::net::IpAddr>().map_or(false, |a| a.is_loopback())
                };
                // observe_outbound: are we hitting many ports on the same remote IP?
                // (The detector's message already starts with "SWEEP:" — the
                // old "SWEEP — SWEEP: …" doubled it.)
                if let Some(alert) = if loopback { None } else { self.scan_detector.observe_outbound(
                    &sc.key.remote_addr, sc.key.remote_port, now) }
                {
                    self.push_threat_alert(now, format!("\u{26A1} {}", alert), AlertTag::Foe);
                    self.push_toast(format!("\u{26A1} {}", alert), theme::COLOR_FOE, now);
                    self.record_signal(SecuritySignal::new(
                        now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                        SignalKind::ScanDetected, 60, alert,
                    ));
                }
                // observe_inbound: is the same remote IP hitting many of our ports?
                // Only track service-range ports (< 49152). Ephemeral outbound ports
                // (49152+) are per-connection and would cause false scan alerts when
                // making multiple connections to the same server.
                if sc.key.local_port < 49152 && !loopback {
                    if let Some(alert) = self.scan_detector.observe_inbound(
                        &sc.key.remote_addr, sc.key.local_port, now)
                    {
                        let msg = if alert.starts_with("SCAN") { alert } else { format!("SCAN: {}", alert) };
                        self.push_threat_alert(now, format!("\u{26A1} {}", msg), AlertTag::Foe);
                        self.push_toast(format!("\u{26A1} {}", msg), theme::COLOR_FOE, now);
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::ScanDetected, 60, msg,
                        ));
                    }
                }

                // Lateral movement — per-process distinct private-IP sweep.
                // Only private (RFC-1918) IPs are meaningful here; public IPs
                // belong to the outbound sweep detector.
                if crate::utils::net::is_private_ip(&sc.key.remote_addr) {
                    if let Some(alert) = self.lateral_detector.observe(
                        &proc_name, &sc.key.remote_addr, now)
                    {
                        self.push_threat_alert(now, format!("\u{26A1} {}", alert), AlertTag::Foe);
                        sound::play_foe_alert();
                        self.push_toast(format!("\u{26A1} {}", alert), theme::COLOR_FOE, now);
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::LateralMovement, 75, format!("LATERAL: {}", alert),
                        ));
                    }
                }

                // ── Classification ──────────────────────────────────
                // The name behind the address (if the lookup was seen) lets
                // the LOLBin rule tell Microsoft's services from customer
                // content on Microsoft's cloud.
                let host = self.host_behind(&sc.key.remote_addr);
                let mut cr = self.tracker.classify_ext_host(
                    &sc.key.remote_addr, &proc_name, sc.key.remote_port, host.as_deref());
                if cr.reason.starts_with(LOLBIN_PENDING_PREFIX) && self.lolbin_pending.len() < 128 {
                    self.lolbin_pending.push(LolbinPending {
                        key: sc.key.clone(), pid: sc.pid, name: proc_name.clone(), first_seen: sc.first_seen,
                    });
                }

                // Upgrade classification using process integrity signals (signing + spawn chain).
                // Only fires when the IP-based classifier didn't already name the connection a Foe,
                // or when the process itself is a masquerade — either way we want the stronger label.
                if cr.classification != Classification::Foe {
                    if let Some(integrity_cr) = self.tracker.check_process_integrity(
                        &proc_name, proc_signed, &spawn_chain)
                    {
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            if integrity_cr.reason.contains("masquerade") {
                                SignalKind::Masquerade
                            } else {
                                SignalKind::SpawnChain
                            },
                            85, format!("INTEGRITY: {}", integrity_cr.reason),
                        ));
                        cr = integrity_cr;
                    }
                }

                // Trusted *by name* (the trusted-programs list) holds only while
                // the binary is the program that was trusted (C3): a copied name
                // must not inherit it. Waits for the signature verdict.
                if cr.classification == Classification::Friend && cr.reason == FRIEND_PROCESS_REASON {
                    let verified = !sig_pending && !proc_path.is_empty()
                        && self.identity.trust_ok(&proc_path, proc_signed, &proc_signer);
                    if !verified {
                        cr = crate::core::models::ClassifyResult::with_reason(Classification::Unknown,
                            if sig_pending { FRIEND_PROCESS_PENDING } else { FRIEND_PROCESS_MISMATCH });
                    }
                }

                // CONTESTED (C7): your FRIEND mark wins, but a threat-list hit on
                // the same address is shown, not hidden.
                if cr.classification == Classification::Friend
                    && self.tracker.manual_mark(&sc.key.remote_addr) == Some(Classification::Friend)
                {
                    if let Some((src, at)) = self.tracker.contest(&sc.key.remote_addr) {
                        let when = at.map(|t| {
                            use chrono::TimeZone;
                            chrono::Local.timestamp_opt(t as i64, 0).single()
                                .map(|d| format!(" on {}", d.format("%Y-%m-%d"))).unwrap_or_default()
                        }).unwrap_or_default();
                        cr.reason = format!("{}you marked it FRIEND{}; it is on {}", CONTESTED_PREFIX, when, src);
                    }
                }

                // ASN-DROP — flag connections to autonomous systems on the
                // Spamhaus ASN-DROP list, matched by AS number from the GeoIP
                // lookup. Applied here (not in classify_ext) because the ASN is
                // only known after the geo lookup.
                let mut asn_drop_num: Option<u32> = None;
                if cr.classification != Classification::Foe {
                    if let Some(ti) = self.tracker.threat_intel.as_deref() {
                        if let Some(asn) = ti.asn_drop_hit(&geo.asn) {
                            let mut hit = crate::core::models::ClassifyResult::with_reason(
                                Classification::Foe,
                                format!("asn-drop: AS{} on Spamhaus DROP", asn),
                            );
                            hit.is_intel_hit = true;
                            cr = hit;
                            asn_drop_num = Some(asn);
                        }
                    }
                }
                // Record the ASN-DROP signal AFTER the `ti` borrow of self.tracker ends.
                if let Some(asn) = asn_drop_num {
                    self.record_signal(SecuritySignal::new(
                        now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                        SignalKind::AsnDrop, 90, format!("ASN-DROP: AS{} on Spamhaus DROP", asn),
                    ));
                }

                // Behavioural engines (public peers only). These were loaded,
                // pruned and persisted but never *fed* after the app.rs recovery,
                // so BASELINE / ANOMALY / RULE signals — and every playbook and
                // correlation rule keyed on them — could never fire.
                let mut habit = Habit::Untrained;
                // C6: were you using this program when it connected?
                let intent = crate::core::intent::judge(sc.pid, &proc_name, sc.first_seen);
                // Acting on its own, unsigned (settled), somewhere new: the
                // pattern ANOMALY and EXFIL weigh more heavily.
                let on_its_own_unsigned = intent == Intent::Autonomous && !proc_signed && !sig_pending;
                // PID 0 (System Idle) only holds other programs' leftover
                // TIME_WAIT sockets and PID 4 is the kernel: neither is a program
                // with habits. Profiling them raised "System Idle — new-ASN,
                // off-hours" ANOMALY incidents (a false alarm is a bug).
                if !crate::utils::net::is_local_ip(&sc.key.remote_addr) && sc.pid > 4 {
                    // D6: first time online for a signed program in a user folder?
                    if !sc.inbound { self.maybe_scan_sideload(sc.pid, &proc_path, proc_signed, sig_pending); }
                    // Per-process remote-port baseline (T1571 non-standard port).
                    if let Some(msg) = self.port_baseline.observe(&proc_name, sc.key.remote_port, now) {
                        self.emit_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::BaselineDeviation, 45, msg));
                    }
                    // What's new about this destination, read BEFORE the UEBA
                    // profile adopts it — the exfil detector judges this flow later.
                    let novelty = self.behavior.novelty(&proc_name, &geo.asn, &geo.country_code, now);
                    habit = match novelty {
                        Some(n) if n.new_destination => Habit::NewNetwork,
                        Some(_) => Habit::KnownNetwork,
                        None => Habit::Untrained,
                    };
                    // NEW TODAY (G3): a trained program reaching a network it never
                    // used (browsers do this all day; they aren't news).
                    if habit == Habit::NewNetwork
                        && !crate::core::webservice::BROWSERS.contains(&proc_name.to_ascii_lowercase().as_str())
                    {
                        let org: String = geo.asn.split_whitespace().take(3).collect::<Vec<_>>().join(" ");
                        let where_ = if geo.country_code.is_empty() { org.clone() } else { format!("{} ({})", org, geo.country_code) };
                        self.firsts.note(FirstKind::Destination, format!("dest|{}|{}", proc_name.to_ascii_lowercase(), geo.asn),
                            format!("{} reached a network it has never used: {}", proc_name, where_), now);
                    }
                    let novelty = novelty.unwrap_or_default();
                    // UEBA: new ASN / new country / off-hours for a trained process.
                    if let Some(rep) = self.behavior.observe(&proc_name, &geo.asn, &geo.country_code, now) {
                        let (score, why) = if on_its_own_unsigned && novelty.new_destination {
                            (rep.score.saturating_add(10).min(100), " \u{2014} unsigned, and it acted on its own (nobody was using it)")
                        } else {
                            (rep.score, "")
                        };
                        let detail = format!("ANOMALY: {} \u{2014} {} (score {}){}",
                            proc_name, rep.reasons.join(", "), score, why);
                        self.emit_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::BehaviorAnomaly, score, detail));
                    }
                    // User-defined behavioural rules (rate / country diversity).
                    for msg in self.rule_engine.evaluate(&proc_name, &geo.country_code, now) {
                        self.emit_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::RuleViolation, 55, format!("RULE: {}", msg)));
                    }
                    // DNS provenance: judged a few seconds from now, once ETW has
                    // delivered the lookup that (normally) preceded this connect.
                    // Inbound peers dialled us — nobody here resolved them.
                    if !sc.inbound {
                        self.dns_prov.queue(EgressCandidate {
                            ip: sc.key.remote_addr.clone(), port: sc.key.remote_port, pid: sc.pid,
                            process: proc_name.clone(), path: proc_path.clone(), queued: now,
                            start: self.resolver.start_time(sc.pid),
                        });
                        // Exfil inversion: follow this connection's ETW byte counts
                        // (there are none to follow without ETW).
                        if self.etw.is_available() {
                            let dest = match (geo.asn.trim(), geo.country_code.trim()) {
                                ("", "") => String::new(),
                                (a, "") => a.to_string(),
                                ("", c) => c.to_string(),
                                (a, c) => format!("{a}, {c}"),
                            };
                            self.exfil.begin(sc.key.clone(), FlowContext {
                                pid: sc.pid, process: proc_name.clone(), remote: sc.key.remote_addr.clone(),
                                port: sc.key.remote_port, dest,
                                new_dest: novelty.new_destination, off_hours: novelty.off_hours,
                            }, now);
                        }
                    }
                }

                // Offline IOC feeds (data/iocs/): SHA-256 the process binary once per
                // path (cached), and check both that hash and the reverse-DNS name
                // against the loaded hash / domain feeds. A hit upgrades the verdict to
                // Foe. Skipped once already a Foe (nothing to upgrade) or when no IOC
                // feeds are loaded (the common air-gapped-with-no-feeds case).
                if cr.classification != Classification::Foe && self.ioc.total() > 0 {
                    let mut ioc_reason: Option<String> = None;
                    if !proc_path.is_empty() {
                        // Hash from cache, else hash on the FileIntelWorker and
                        // evaluate when it lands (`apply_file_verdict`).
                        let hex = match self.exe_hash_cache.get(&proc_path) {
                            Some(h) => h.clone(),
                            None => {
                                if self.ioc.hash_count() > 0 {
                                    self.file_intel.request(&proc_path, true);
                                }
                                None
                            }
                        };
                        if let Some(h) = hex {
                            if self.ioc.hash_hit(&h) {
                                let short = &h[..h.len().min(16)];
                                ioc_reason = Some(format!("ioc: binary sha256 {}\u{2026}", short));
                            }
                        }
                    }
                    if ioc_reason.is_none() {
                        if let Some(host) = self.dns_cache.get(&sc.key.remote_addr) {
                            if !host.is_empty() && self.ioc.domain_hit(host) {
                                ioc_reason = Some(format!("ioc: domain {}", host));
                            }
                        }
                    }
                    if let Some(reason) = ioc_reason {
                        let mut hit = crate::core::models::ClassifyResult::with_reason(
                            Classification::Foe, reason.clone());
                        hit.is_intel_hit = true;
                        cr = hit;
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::IocHashHit, 95, format!("IOC: {} \u{2014} {}", proc_name, reason),
                        ));
                    }
                }

                // Activity signal
                let level = match cr.classification {
                    Classification::Foe => 0.9,
                    Classification::Unknown => 0.5,
                    Classification::Friend => 0.2,
                };
                self.signal.push_activity(level);

                // Classify the nature of this foe verdict up-front so it can drive
                // both alert tagging and the stored record fields.
                let intel_hit        = cr.is_intel_hit;
                let policy_violation = cr.reason.starts_with("policy");
                let should_auto_block = cr.policy_action == "block";

                // Alert for foes — sound + toast + alert panel entry
                if cr.classification == Classification::Foe {
                    let msg = if cr.reason.is_empty() {
                        format!("{} \u{2192} {}:{}", proc_name, sc.key.remote_addr, sc.key.remote_port)
                    } else {
                        format!("{} \u{2192} {}:{} ({})", proc_name, sc.key.remote_addr, sc.key.remote_port, cr.reason)
                    };
                    // Policy-rule violations get their own tag/colour so they read
                    // distinctly from blocklist/heuristic foes in the alert panel.
                    let tag = if policy_violation { AlertTag::Policy } else { AlertTag::Foe };
                    self.push_threat_alert(now, msg.clone(), tag);
                    // CRT klaxon
                    sound::play_foe_alert();
                    // In-app toast
                    self.push_toast(format!("\u{26A0} FOE: {}", msg), theme::COLOR_FOE, now);
                    // Update tray tooltip with foe count
                    #[cfg(target_os = "windows")]
                    self.update_tray_tooltip();

                    // Feed correlation for policy-rule violations and blocklist intel
                    // hits (ASN-DROP / integrity / honeypot recorded their own signals
                    // above, so they are excluded here to avoid double-counting).
                    if policy_violation {
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::PolicyViolation, 70, format!("POLICY: {}", cr.reason),
                        ));
                    } else if intel_hit
                        && !cr.reason.starts_with("asn-drop")
                    {
                        self.record_signal(SecuritySignal::new(
                            now, sc.pid, proc_name.clone(), Some(sc.key.remote_addr.clone()),
                            SignalKind::IntelHit, 80, format!("INTEL: {}", cr.reason),
                        ));
                    }
                }

                let record = ConnectionRecord {
                    key:                 sc.key.clone(),
                    pid:                 sc.pid,
                    state:               sc.state.clone(),
                    classification:      cr.classification,
                    process_name:        proc_name.clone(),
                    process_path:        proc_path,
                    parent_process_name: parent_name,
                    geo,
                    first_seen:          sc.first_seen,
                    last_seen:           sc.last_seen,
                    blocked:             should_auto_block,
                    honeypot_suspect:    cr.honeypot_score >= 60,
                    intel_hit,
                    policy_violation,
                    signed:              proc_signed,
                    signer:              proc_signer,
                    sig_pending,
                    spawn_chain,
                    tx_bytes:            0,
                    rx_bytes:            0,
                    inbound:             sc.inbound,
                    verdict_reason:      cr.reason.clone(),
                    habit,
                    evidence:            Default::default(),
                    intent,
                };

                // Track process timeline
                let e = self.proc_timeline.entry(proc_name.clone())
                    .or_insert((sc.first_seen, sc.first_seen));
                if sc.first_seen < e.0 { e.0 = sc.first_seen; }
                if sc.last_seen  > e.1 { e.1 = sc.last_seen;  }

                // Track new-connection rate
                self.conn_rate_window.push_back(now);

                // EXPOSURE learning: another computer came in through a door
                // (not this PC talking to itself).
                if sc.inbound && sc.key.protocol == "TCP" && sc.key.remote_addr != sc.key.local_addr {
                    let peer = crate::utils::net::normalize_ip(&sc.key.remote_addr);
                    if peer.parse::<std::net::IpAddr>().map_or(false, |a| !a.is_loopback() && !a.is_unspecified()) {
                        let key = crate::core::door_fix::Target::for_door(true, sc.key.local_port).key;
                        let kind = self.net_kind();
                        self.door_usage.observe_use(&key, &peer, kind, now);
                    }
                }

                // Log entry
                self.conn_log.add(
                    &sc.key, sc.pid, &sc.state, &record.process_name, cr.classification);

                // Binary still being verified in the background (signature and/or
                // IOC hash): remember this connection so the verdict can upgrade it
                // (and alert) even after it has closed.
                let hash_pending = self.ioc.hash_count() > 0 && !record.process_path.is_empty()
                    && !self.exe_hash_cache.contains_key(&record.process_path);
                if (record.sig_pending || hash_pending) && !record.process_path.is_empty() {
                    // Guarantee a job exists for this waiter (deduplicated if one
                    // is already queued) — e.g. signature cached but hash not yet.
                    self.file_intel.request(&record.process_path, hash_pending);
                    let w = self.sig_waiters.entry(record.process_path.clone()).or_default();
                    if w.len() < 200 {
                        w.push(SigWaiter {
                            key: sc.key.clone(), pid: sc.pid, name: proc_name.clone(),
                            chain: record.spawn_chain.clone(), inbound: sc.inbound,
                            upgradable: cr.classification != Classification::Foe
                                || cr.reason.starts_with("suspicious spawn chain"),
                        });
                    }
                }

                // A reused 5-tuple whose old record is still in its CLOSED grace
                // replaces that record in place (two rows with one key made the
                // grid's row ids, selection and expansion ambiguous).
                let idx = match self.record_map.get(&sc.key) {
                    Some(&old) if old < self.records.len() => { self.records[old] = record; old }
                    _ => { self.records.push(record); self.records.len() - 1 }
                };
                self.record_map.insert(sc.key.clone(), idx);
                self.apply_pending_etw_bytes(&sc.key, idx);
                self.assess_record(idx, now);
                // Loopback sentinel (D4): a browser's debugging port in use?
                if loopback { self.check_loopback(idx, now); }
                // Download provenance (D1) for a binary verified earlier this
                // session: judged on its first public outbound connection.
                if !sig_pending && !sc.inbound && !crate::utils::net::is_local_ip(&sc.key.remote_addr) {
                    let path = self.records[idx].process_path.clone();
                    if !path.is_empty() && !self.download_checked.contains(&path.to_ascii_lowercase()) {
                        self.check_download(&path, proc_signed, sc.pid, &proc_name,
                            &sc.key.remote_addr.clone(), sc.key.remote_port, now);
                    }
                    self.check_removable(&path, proc_signed, sc.pid, &proc_name, &sc.key.remote_addr.clone(), sc.key.remote_port, now);
                }

                // Auto-block when a process policy sets action = "block" — either a
                // Monitor-mode block rule or a Zero-Trust Enforce-mode egress denial.
                // Kick the in-flight connection AND add a firewall rule so future
                // attempts are dropped too (detect-then-block; true inline hold would
                // need a WFP callout driver, out of scope).
                if should_auto_block {
                    let zt = cr.reason.contains("Zero-Trust");
                    // Kick inline (one fast syscall: the live connection dies now);
                    // the netsh rule is queued on the FirewallWorker — it used to
                    // run here, twice per matching connection, freezing the UI
                    // during a burst. A peer already blocked this session skips
                    // netsh entirely instead of stacking duplicate rules.
                    let (_kick_ok, kick_msg) = self.firewall.kick_connection(
                        &sc.key.local_addr, sc.key.local_port,
                        &sc.key.remote_addr, sc.key.remote_port);
                    let ip = sc.key.remote_addr.clone();
                    let label = if zt { "ZERO-TRUST BLOCK" } else { "AUTO-BLOCK (policy)" };
                    // Per-app egress: the rule is scoped to THIS executable, so the
                    // same address stays reachable for every other program.
                    let program = self.records.get(idx).map(|r| r.process_path.clone()).unwrap_or_default();
                    if program.is_empty() {
                        // Without the binary's path a per-app rule is impossible, and a
                        // machine-wide rule would overblock — kick only, and say so.
                        self.push_threat_alert(
                            now,
                            format!("\u{1F6AB} {}: {} ({}) \u{2014} Kick: {} | Block: skipped \u{2014} process path unknown, per-app rule impossible",
                                label, ip, proc_name, kick_msg),
                            AlertTag::Foe,
                        );
                    } else if !self.queue_block(&ip, Some(&program), FwOrigin::Policy { zero_trust: zt, kick_msg: kick_msg.clone() }) {
                        self.push_threat_alert(
                            now,
                            format!("\u{1F6AB} {}: {} ({}) \u{2014} Kick: {} | Block: already blocked / in progress", label, ip, proc_name, kick_msg),
                            AlertTag::Foe,
                        );
                    }
                    self.push_toast(
                        format!("\u{1F6AB} {}: {}",
                            if zt { "ZT-BLOCKED" } else { "AUTO-BLOCKED" }, sc.key.remote_addr),
                        theme::COLOR_FOE, now,
                    );
                }
            }

            // Closed connections
            for key in &diff.closed {
                self.conn_log.close_entry(key);
                self.exfil.end(key, now);
                if let Some(&idx) = self.record_map.get(key) {
                    if idx < self.records.len() {
                        // Mark as closed and stamp the close time, so prune_closed's
                        // 30 s grace runs from NOW (last_seen was the last *state
                        // change*, so long-lived connections vanished instantly).
                        self.records[idx].state = "CLOSED".to_string();
                        self.records[idx].last_seen = now;
                    }
                }
                // Don't remove from records/map — keep visible until next cleanup
            }

            // State updates
            for sc in &diff.updated {
                if let Some(&idx) = self.record_map.get(&sc.key) {
                    if idx < self.records.len() {
                        self.records[idx].state = sc.state.clone();
                        self.records[idx].last_seen = sc.last_seen;
                    }
                }
            }
        }

        // Prune closed connections after they've been visible for a while
        self.prune_closed();
    }

    /// Render active toast notifications stacked in the lower-right corner, each
    /// fading over its final ~1.5 s, dropping any that have expired. Toasts are
    /// UNIX-time stamped (every `push_toast` caller uses `SystemTime::now()`), so
    /// expiry/fade must use the same clock — NOT egui's since-start time.
    fn show_toasts(&mut self, ctx: &egui::Context) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        self.toasts.retain(|t| !t.is_expired(now));
        if self.toasts.is_empty() { return; }

        let mut dismiss: Option<u64> = None;
        let mut dismiss_all = false;
        let mut menu_action: Option<TableAction> = None;
        let mut filter_proc: Option<String> = None;
        let toasts: Vec<(u64, String, egui::Color32, f32, Option<String>, Option<String>)> =
            self.toasts.iter()
            .map(|t| (t.id, t.message.clone(), t.color, t.alpha(now), t.ip.clone(), t.proc_name.clone()))
            .collect();
        let total = toasts.len();
        for (i, (id, msg, color, a, ip, proc)) in toasts.iter().enumerate().rev() {
            let offset_y = -12.0 - (total - 1 - i) as f32 * 34.0;
            let area = egui::Area::new(egui::Id::new(("toast", *id)))
                .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-12.0, offset_y))
                .order(egui::Order::Tooltip);
            area.show(ctx, |ui| {
                let fill = egui::Color32::from_rgba_unmultiplied(18, 18, 14, (230.0 * a) as u8);
                let stroke = egui::Stroke::new(1.0_f32,
                    egui::Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), (220.0 * a) as u8));
                egui::Frame::default().fill(fill).stroke(stroke)
                    .rounding(egui::Rounding::same(4.0))
                    .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                    .show(ui, |ui| {
                        let txt: String = msg.chars().take(72).collect();
                        let resp = ui.label(egui::RichText::new(txt).monospace().size(9.5)
                            .color(egui::Color32::from_rgba_unmultiplied(
                                color.r(), color.g(), color.b(), (255.0 * a) as u8)));
                        if resp.clicked() { dismiss = Some(*id); }
                        // Right-click actions — act on the IP / process the toast
                        // was raised for (both parsed out of the message at push time).
                        resp.context_menu(|ui| {
                            if let Some(ip) = ip {
                                ui.label(egui::RichText::new(ip).monospace().size(9.0)
                                    .color(theme::COLOR_GOLD_BRIGHT));
                                ui.separator();
                                if ui.button("\u{2714} Mark Friend").clicked() { menu_action = Some(TableAction::MarkFriend(ip.clone())); ui.close_menu(); }
                                if ui.button("\u{2716} Mark Foe").clicked()    { menu_action = Some(TableAction::MarkFoe(ip.clone()));    ui.close_menu(); }
                                if ui.button("\u{1F6AB} Block IP").clicked()   { menu_action = Some(TableAction::BlockIP(ip.clone()));    ui.close_menu(); }
                                if ui.button("\u{1F4CB} Copy IP").clicked()    { menu_action = Some(TableAction::CopyIP(ip.clone()));     ui.close_menu(); }
                            }
                            if let Some(p) = proc {
                                if ui.button(format!("\u{1F50E} Filter: {}", p)).clicked() {
                                    filter_proc = Some(p.clone()); ui.close_menu();
                                }
                            }
                            ui.separator();
                            if ui.button("Dismiss").clicked()     { dismiss = Some(*id); ui.close_menu(); }
                            if ui.button("Dismiss all").clicked() { dismiss_all = true; ui.close_menu(); }
                        });
                    });
            });
        }
        if dismiss_all {
            self.toasts.clear();
        } else if let Some(id) = dismiss {
            self.toasts.retain(|t| t.id != id);
        }
        if let Some(a) = menu_action { self.table.pending_actions.push(a); }
        if let Some(p) = filter_proc { self.table.search = p; }
    }

    fn poll_blocklist_update(&mut self) {
        let done = if let Some(ref rx) = self.blocklist_rx {
            let mut finished = false;
            let mut to_reload = false;
            loop {
                match rx.try_recv() {
                    Ok(BlocklistMsg::Progress(msg)) => {
                        self.alerts.push(msg, AlertTag::Info);
                    }
                    Ok(BlocklistMsg::Done { files, entries }) => {
                        self.alerts.push(
                            format!("Blocklist update complete: {} files, {} entries loaded", files, entries),
                            AlertTag::Info,
                        );
                        finished = true;
                        to_reload = true;
                    }
                    Ok(BlocklistMsg::Error(msg)) => {
                        self.alerts.push(format!("Blocklist update error: {}", msg), AlertTag::Warn);
                        finished = true;
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => { finished = true; break; }
                }
            }
            if to_reload {
                let blocklist_dir = self.data_dir.join("blocklists");
                self.tracker.threat_intel = Some(Box::new(ThreatIntel::new(&blocklist_dir)));
            }
            finished
        } else {
            false
        };
        if done {
            self.blocklist_rx = None;
        }
    }

    fn save_window_state(&mut self, ctx: &egui::Context) {
        let _span = crate::utils::perf::span("save_window_state"); // TS_PERF=1 only
        // Never persist geometry while hidden to the tray or minimized: Windows
        // then reports a parked (-32000,-32000) / zero rect, and the next launch
        // would restore the window off-screen. (The 5 s autosave ran regardless.)
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let outer = ctx.input(|i| i.viewport().outer_rect);
        if self.window_hidden || minimized {
            return;
        }
        let Some(outer) = outer else { return };
        if outer.left() <= -10_000.0 || outer.top() <= -10_000.0 || outer.width() < 200.0 {
            return;
        }
        let rect = ctx.input(|i| i.screen_rect());
        let pos = (outer.left(), outer.top());
        let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));

        #[derive(serde::Serialize)]
        struct WindowState {
            x: f32,
            y: f32,
            width: f32,
            height: f32,
            maximized: bool,
        }

        let state = WindowState {
            x: pos.0,
            y: pos.1,
            width: rect.width(),
            height: rect.height(),
            maximized,
        };

        // Only when it moved or resized (this runs every 5 s), and off the UI
        // thread: the crash-safe write's flush to disk cost 8–47 ms a time.
        let path = self.data_dir.join("window_state.json");
        if let Ok(json) = serde_json::to_string_pretty(&state) {
            if json != self.window_state_saved {
                crate::utils::fsx::write_atomic_later(&path, json.clone().into_bytes());
                self.window_state_saved = json;
            }
        }
    }

    /// Process activity timeline: one horizontal bar per process, spanning from
    /// its first-seen to last-seen this session, scaled across the session window.
    /// Reconstructed against `proc_timeline` (process -> (first_seen, last_seen)).
    fn show_timeline_tab(&mut self, ui: &mut egui::Ui) {
        if self.proc_timeline.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.label(egui::RichText::new("NO PROCESS ACTIVITY YET")
                    .monospace().size(12.0).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }
        // Session window bounds.
        let mut t_min = f64::INFINITY;
        let mut t_max = 0.0_f64;
        for (_, (f, l)) in self.proc_timeline.iter() {
            if *f < t_min { t_min = *f; }
            if *l > t_max { t_max = *l; }
        }
        if !t_min.is_finite() || t_max <= t_min { t_max = t_min + 1.0; }
        let span = (t_max - t_min).max(1.0);

        let mut rows: Vec<(String, f64, f64)> = self.proc_timeline.iter()
            .map(|(k, (f, l))| (k.clone(), *f, *l)).collect();
        rows.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} process(es)", rows.len()))
                .monospace().size(10.0).color(theme::P_PHOSPHOR));
            ui.label(egui::RichText::new("(first-seen \u{2192} last-seen this session)")
                .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
        });
        ui.separator();

        egui::ScrollArea::vertical()
            .id_source("timeline_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for (name, first, last) in &rows {
                    ui.horizontal(|ui| {
                        let short: String = name.chars().take(20).collect();
                        ui.label(egui::RichText::new(format!("{:<20}", short))
                            .monospace().size(9.5).color(theme::COLOR_TEXT));
                        let (rect, _) = ui.allocate_exact_size(
                            egui::vec2(ui.available_width().max(60.0), 10.0), egui::Sense::hover());
                        ui.painter().rect_filled(rect, 2.0, DASH_TRACK);
                        let x0 = rect.left() + rect.width() * ((first - t_min) / span) as f32;
                        let x1 = rect.left() + rect.width() * ((last - t_min) / span) as f32;
                        let bar = egui::Rect::from_min_max(
                            egui::pos2(x0, rect.top()), egui::pos2((x1).max(x0 + 2.0), rect.bottom()));
                        ui.painter().rect_filled(bar, 2.0, theme::COLOR_GOLD_BRIGHT);
                    });
                    ui.add_space(2.0);
                }
            });
    }

    fn reload_intel(&mut self) {
        let blocklist_dir = self.data_dir.join("blocklists");
        let policy_path = self.data_dir.join("process_policies.json");
        let hp_config = self.data_dir.join("honeypot_config.json");

        self.tracker.threat_intel = Some(Box::new(ThreatIntel::new(&blocklist_dir)));
        self.tracker.process_policy = Some(Box::new(ProcessPolicyEngine::new(&policy_path)));
        self.tracker.honeypot = Some(Box::new(HoneypotDetector::new(&hp_config)));

        self.alerts.push("Intel, policies, and honeypot config reloaded", AlertTag::Info);
    }

    // ── Blocklist on-demand update ─────────────────────────────────

    fn start_blocklist_update(&mut self) {
        if self.blocklist_rx.is_some() {
            self.alerts.push("Blocklist update already in progress", AlertTag::Warn);
            return;
        }

        let (tx, rx) = mpsc::channel::<BlocklistMsg>();
        self.blocklist_rx = Some(rx);
        self.alerts.push("Blocklist update started — downloading from free intelligence feeds...", AlertTag::Info);

        let blocklist_dir = self.data_dir.join("blocklists");

        std::thread::spawn(move || {
            let _ = std::fs::create_dir_all(&blocklist_dir);
            let mut total_files = 0usize;

            for (url, filename) in BLOCKLIST_SOURCES {
                let dest = blocklist_dir.join(filename);
                let _ = tx.send(BlocklistMsg::Progress(format!("Downloading {} ...", filename)));

                // Use PowerShell Invoke-WebRequest (available on all modern Windows)
                // quiet_command: no console-window flash per download. Values are
                // embedded in single-quoted PowerShell literals, where the only
                // special character is ' (escaped by doubling) — a path like
                // C:\Users\O'Brien\... broke the old command.
                let ps_quote = |s: &str| s.replace('\'', "''");
                let result = crate::utils::proc::quiet_command("powershell")
                    .args([
                        "-NoProfile", "-NonInteractive", "-Command",
                        &format!(
                            "try {{ (Invoke-WebRequest -Uri '{}' -UseBasicParsing -TimeoutSec 30).Content | Set-Content -Encoding UTF8 '{}' }} catch {{ Write-Error $_.Exception.Message; exit 1 }}",
                            ps_quote(url),
                            ps_quote(&dest.display().to_string())
                        ),
                    ])
                    .output();

                match result {
                    Ok(out) if out.status.success() => {
                        total_files += 1;
                        let _ = tx.send(BlocklistMsg::Progress(
                            format!("\u{2714} {} saved", filename)));
                    }
                    Ok(out) => {
                        let err = String::from_utf8_lossy(&out.stderr).to_string();
                        let _ = tx.send(BlocklistMsg::Progress(
                            format!("\u{2716} {} failed: {}", filename,
                                err.lines().next().unwrap_or("unknown error"))));
                    }
                    Err(e) => {
                        let _ = tx.send(BlocklistMsg::Error(
                            format!("PowerShell unavailable: {}", e)));
                        return;
                    }
                }
            }

            // Count total entries after all downloads
            let total_entries: usize = BLOCKLIST_SOURCES.iter()
                .map(|(_, fname)| {
                    std::fs::read_to_string(blocklist_dir.join(fname))
                        .unwrap_or_default()
                        .lines()
                        .filter(|l| {
                            let t = l.trim();
                            !t.is_empty() && !t.starts_with('#') && !t.starts_with(';')
                        })
                        .count()
                })
                .sum();

            let _ = tx.send(BlocklistMsg::Done { files: total_files, entries: total_entries });
        });
    }

    /// Floating detail window for a selected remote IP (set via `inspect_target`):
    /// geolocation, ASN, and the live connections to that peer. Reconstructed
    /// against `inspect_target: Option<(ip, process)>`, `geo`, and `records`.
    /// Open (or retarget) the inspect window for `ip`, placed next to `anchor`
    /// — the clicked node's screen position — or, when None, next to the mouse.
    // ── Action Center ───────────────────────────────────────────────

    /// Cases from current state, rebuilt only when that state changed.
    fn action_cases(&mut self) -> std::rc::Rc<Vec<Case>> {
        let _span = crate::utils::perf::span("action_cases"); // TS_PERF=1 only
        let frozen_key = if self.freezer.is_empty() { (0, 0) } else {
            let minute = (SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() / 60) as u64;
            (self.freezer.list().len() + self.freezer.list().iter().filter(|f| f.jailed).count() * 100, minute)
        };
        let key: AcKey = (self.records_gen, self.alerts.next_id(), self.alerts.count(), self.signals.total(),
                          self.correlation.len(), self.lan.len(), self.is_elevated, self.etw.is_available(), frozen_key);
        if let Some((k, c)) = &self.ac_cache {
            if *k == key { return c.clone(); }
        }
        let alerts: Vec<AlertInput> = self.alerts.entries().iter()
            .filter(|e| e.threat && !matches!(e.tag, AlertTag::Info | AlertTag::Friend))
            .map(|e| AlertInput { id: e.id, time: e.timestamp.clone(), message: e.message.clone(),
                                  guide: e.guide, ip: e.ip.clone(), exe: e.exe.clone() })
            .collect();
        let devices: Vec<DeviceInput> = self.lan.devices().iter()
            .map(|d| DeviceInput { ip: d.ip.clone(), mac: d.mac.clone(), trusted: d.trusted }).collect();
        let incidents = self.correlation.ranked();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let frozen: Vec<ac::FrozenInput> = self.freezer.list().iter().map(|f| ac::FrozenInput {
            pid: f.pid, name: f.name.clone(), path: f.path.clone(), remaining: f.remaining(now),
            since: fmt_when(f.since), suspended: f.suspended, jailed: f.jailed,
        }).collect();
        let mut built = ac::build_cases(&self.records, &incidents, &alerts, &devices, &frozen,
            SystemState { elevated: self.is_elevated, etw: self.etw.is_available() });
        // P8: an incident's story leads with where it started.
        for c in built.iter_mut().filter(|c| c.source == ac::CaseSource::Incident) {
            let Some(inc) = incidents.iter().find(|i| c.id == format!("inc|{}", i.id)) else { continue };
            if let Some(origin) = self.download_origin(&Self::incident_family(inc), now) {
                c.story = Some(field_guide::describe_incident_from(inc, Some(&origin)));
            }
        }
        // P9: unreviewed new-program cards.
        for card in self.probation.pending_cards() {
            let pids: Vec<u32> = self.records.iter().filter(|r| r.pid > 4 && r.process_path.eq_ignore_ascii_case(&card.path))
                .map(|r| r.pid).collect::<std::collections::BTreeSet<u32>>().into_iter().collect();
            built.push(ac::probation_case(card, pids));
        }
        ac::sort_cases(&mut built);
        // P5: a PERSIST+NET case can take its startup entry out.
        for c in built.iter_mut().filter(|c| c.guide == "persist-net") {
            if let Some(p) = c.subject.process.as_deref() {
                c.subject.startup = self.persist_found.iter().rev().find(|(n, _)| n.eq_ignore_ascii_case(p)).map(|(_, e)| e.clone());
            }
        }
        let cases = std::rc::Rc::new(built);
        self.ac_cache = Some((key, cases.clone()));
        cases
    }

    /// Carry out one Action Center action through the same paths the rest of
    /// the UI uses, and record anything that changed state (with its undo).
    fn run_action(&mut self, a: Action) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let what = a.label();
        let needs_admin = "not done \u{2014} needs Administrator".to_string();
        let (outcome, ok, undo): (String, bool, Option<UndoOp>) = match a {
            Action::Inspect { ip, process } => { self.open_inspect(ip, process, None); return; }
            Action::Explain(id) => { self.explain(id); return; }
            Action::GoTo(p) => { self.navigate_to(p); return; }
            Action::CopyText(_) => return, // done by the page itself
            Action::ExportGuide => { self.export_field_guide(); return; }
            Action::CaseFile { process, headline } => {
                self.action_view.note = Some(match self.write_case_file(&process, headline) {
                    Ok(p) => (format!("case file saved \u{2192} {}", p.display()), true),
                    Err(e) => (format!("case file not saved: {}", e), false),
                });
                return;
            }
            // Needs the egui context: done at the top of the next frame.
            Action::RestartAsAdmin => { self.pending_elevate = true; return; }
            Action::ShowFile(path) => {
                let (msg, ok) = show_in_explorer(&path);
                self.action_view.note = Some((msg, ok));
                return;
            }
            Action::MarkFriend(ip) | Action::MarkFoe(ip) if ip.trim().is_empty() => ("no address".into(), false, None),
            Action::MarkFriend(ip) => {
                let prev = self.tracker.manual_mark(&ip);
                self.table.pending_actions.push(TableAction::MarkFriend(ip.clone()));
                ("marked FRIEND".into(), true, Some(UndoOp::RestoreMark { ip, prev }))
            }
            Action::MarkFoe(ip) => {
                let prev = self.tracker.manual_mark(&ip);
                self.table.pending_actions.push(TableAction::MarkFoe(ip.clone()));
                ("marked FOE".into(), true, Some(UndoOp::RestoreMark { ip, prev }))
            }
            Action::BlockIp(_) | Action::UnblockIp(_) | Action::Kick(_) if !self.is_elevated => (needs_admin, false, None),
            Action::BlockIp(ip) => {
                self.fw_worker.submit(FwOp::Block, &ip, FwOrigin::Manual);
                ("firewall rule requested \u{2014} result in ALERTS".into(), true, Some(UndoOp::Unblock(ip)))
            }
            Action::UnblockIp(ip) => {
                self.fw_worker.submit(FwOp::Unblock, &ip, FwOrigin::Manual);
                ("removal requested \u{2014} result in ALERTS".into(), true, Some(UndoOp::Block(ip)))
            }
            Action::Kick(keys) => {
                let mut cut = 0;
                for k in &keys {
                    let (ok, _) = self.firewall.kick_connection(&k.local_addr, k.local_port, &k.remote_addr, k.remote_port);
                    if ok { cut += 1; }
                }
                (format!("cut {} of {}", cut, keys.len()), cut > 0, None)
            }
            Action::AllowForApp { process, ip, port } => {
                let (changed, created) = self.zt_allow(&process, &ip, port);
                if changed {
                    ("added to the allow-list".into(), true, Some(UndoOp::RemoveAllow { process, ip, remove_policy: created }))
                } else {
                    ("already allowed".into(), true, None)
                }
            }
            Action::EndProcess { pid, name } => {
                // Re-check at the moment of acting: the PID must still be that
                // program (PIDs are reused), never Windows-critical, never us.
                let (now_name, _) = self.resolver.resolve(pid);
                if pid <= 4 || pid == std::process::id() || is_protected_process(&name) {
                    ("refused \u{2014} protected program".into(), false, None)
                } else if !now_name.eq_ignore_ascii_case(&name) {
                    ("not done \u{2014} that program is no longer running under this PID".into(), false, None)
                } else if kill_process(pid) {
                    self.alerts.push(format!("Ended {} (pid {}) from the Action Center", name, pid), AlertTag::Warn);
                    ("ended".into(), true, None)
                } else {
                    ("failed \u{2014} Windows refused (it may need Administrator, or it already exited)".into(), false, None)
                }
            }
            Action::Freeze { pid, name, path, minutes } => {
                let now_unix = now;
                let (now_name, now_path) = self.resolver.resolve(pid);
                if pid <= 4 || pid == std::process::id() || is_protected_process(&name) {
                    ("refused \u{2014} protected program".into(), false, None)
                } else if !now_name.eq_ignore_ascii_case(&name) {
                    ("not done \u{2014} that program is no longer running under this PID".into(), false, None)
                } else {
                    let path = if path.is_empty() { now_path } else { path };
                    let start = ProcessResolver::process_start_unix(pid);
                    match self.freezer.freeze(pid, &name, &path, start, minutes, now_unix) {
                        Ok(()) => {
                            let jail = if path.is_empty() {
                                "; network jail not possible (file unknown)".to_string()
                            } else if !self.is_elevated {
                                "; network jail needs Administrator".to_string()
                            } else {
                                self.fw_worker.submit_program_op(FwOp::Jail, &path, FwOrigin::Manual);
                                "; network jail requested".to_string()
                            };
                            let when = if minutes == 0 { "until you thaw it".to_string() }
                                       else { format!("for {} min", minutes) };
                            self.alerts.push(format!("\u{2744} Froze {} (pid {}) {}{}", name, pid, when, jail), AlertTag::Warn);
                            self.records_gen = self.records_gen.wrapping_add(1);
                            (format!("frozen {}{}", when, jail), true, Some(UndoOp::Thaw { pid, name }))
                        }
                        Err(e) => (format!("not frozen \u{2014} {}", e), false, None),
                    }
                }
            }
            Action::KeepTrusting(ip) => {
                self.tracker.keep_trusting(&ip);
                let rows: Vec<usize> = self.records.iter().enumerate()
                    .filter(|(_, r)| r.key.remote_addr == ip && r.verdict_reason.starts_with(CONTESTED_PREFIX))
                    .map(|(i, _)| i).collect();
                for &i in &rows { self.records[i].verdict_reason.clear(); }
                for i in rows { self.assess_record(i, now); }
                self.records_gen = self.records_gen.wrapping_add(1);
                ("kept \u{2014} you'll be asked again when the threat lists change".into(), true, None)
            }
            Action::AddTuneRule { tag, process, publisher } => {
                self.tuning.add_rule(&tag, &process, &publisher, now);
                (format!("{} alerts for {} silenced for 90 days", tag, process), true,
                 Some(UndoOp::DropTuneRule { tag, process, publisher }))
            }
            Action::RemoveTuneRule { id, tag, process, publisher } => {
                self.tuning.remove(id);
                (format!("{} alerts for {} raised again", tag, process), true,
                 Some(UndoOp::ReaddTuneRule { tag, process, publisher }))
            }
            Action::Unmark(ip) => {
                let prev = self.tracker.manual_mark(&ip);
                self.table.pending_actions.push(TableAction::MarkUnknown(ip.clone()));
                ("your mark removed".into(), true, Some(UndoOp::RestoreMark { ip, prev }))
            }
            Action::Thaw { pid, name: _ } => {
                let (msg, ok) = self.thaw_process(pid, "by you");
                (msg, ok, None)
            }
            Action::TrustDevice { mac } => {
                self.lan.set_trusted(&mac, true);
                self.lan.save_if_dirty();
                ("device trusted".into(), true, Some(UndoOp::SetDeviceTrust { mac, trusted: false }))
            }
            Action::SetHostnameLookups(on) => {
                if self.dns.is_enabled() == on {
                    (format!("already {}", if on { "on" } else { "off" }), true, None)
                } else {
                    self.set_hostname_lookups(on);
                    (if on { "on \u{2014} names are asked for from now on".into() }
                     else { "off \u{2014} no more names are asked of your DNS server".into() },
                     true, Some(UndoOp::SetHostnameLookups(!on)))
                }
            }
            Action::ArmDeception => {
                if self.deception.is_enabled() {
                    ("already armed".into(), true, None)
                } else {
                    self.toggle_deception();
                    ("armed \u{2014} details in ALERTS".into(), true, Some(UndoOp::DisarmDeception))
                }
            }
            Action::UpdateGeoIp => {
                if self.geo_updater.busy() {
                    ("already running".into(), true, None)
                } else {
                    self.geo_updater.start(self.data_dir.clone());
                    ("download started \u{2014} checked before use; result in ALERTS".into(), true, None)
                }
            }
            Action::UpdateLists => {
                if self.blocklist_rx.is_some() {
                    ("already running".into(), true, None)
                } else {
                    self.start_blocklist_update();
                    ("download started \u{2014} progress in ALERTS".into(), true, None)
                }
            }
            Action::ZtLearn(process) => {
                let existed = self.tracker.process_policy.as_ref().map_or(false, |e| e.get(&process).is_some());
                self.table.pending_actions.push(TableAction::ZtLearn(process.clone()));
                ("learning \u{2014} the result is in ALERTS".into(), true, (!existed).then(|| UndoOp::DropPolicy { process }))
            }
            Action::ExtendFreeze { pid, name, minutes } => {
                match self.freezer.shift_thaw(pid, minutes as f64 * 60.0, now) {
                    Some(t) => (format!("{} now thaws at {}", name, fmt_hms(t)), true, Some(UndoOp::ShortenFreeze { pid, minutes })),
                    None => ("not changed \u{2014} it isn't on a timer".into(), false, None),
                }
            }
            Action::KeepWatching(id) => {
                self.probation.mark_reviewed(id, true);
                self.probation.save_if_dirty();
                self.ac_cache = None;
                ("off the list \u{2014} still watched like any other program".into(), true, Some(UndoOp::Unreview(id)))
            }
            Action::RemoveStartup(e) if e.loc.machine_wide() && !self.is_elevated => (needs_admin, false, None),
            Action::CloseDoor { .. } | Action::OpenDoor { .. } | Action::TurnOffFeature { .. }
                if !self.is_elevated => (needs_admin, false, None),
            Action::TurnOffFeature { target, .. } if target.cuts_remote_session() && crate::core::door_fix::in_remote_session() =>
                ("not done \u{2014} you're connected to this PC through Remote Desktop; turning it off would cut you off".into(), false, None),
            Action::TurnOffFeature { target, feature } => {
                // Recorded (with its exact undo) when the worker reports back —
                // the prior settings are only known once it has read them.
                let queued = self.feature_worker.submit(crate::core::feature_switch::Job::TurnOff { target, feature });
                let note = if queued { format!("{} \u{2014} requested, result in ALERTS", what) }
                           else { "the feature worker isn't running \u{2014} nothing changed".to_string() };
                self.action_view.note = Some((note.clone(), queued));
                self.door_note = Some((note, queued, now));
                return;
            }
            // Never lock the user out: closing Remote Desktop from inside a
            // Remote Desktop session would cut them off from this PC.
            Action::CloseDoor { target, .. } if target.cuts_remote_session() && crate::core::door_fix::in_remote_session() =>
                ("not done \u{2014} you're connected to this PC through Remote Desktop; closing it would cut you off".into(), false, None),
            Action::CloseDoor { target, scope } => {
                self.fw_worker.submit_door(FwOp::CloseDoor, target.clone(), scope, FwOrigin::Manual);
                ("firewall rule requested \u{2014} result in ALERTS".into(), true, Some(UndoOp::OpenDoor { target, scope }))
            }
            Action::OpenDoor { target, scope } => {
                self.fw_worker.submit_door(FwOp::OpenDoor, target.clone(), scope, FwOrigin::Manual);
                ("removal requested \u{2014} result in ALERTS".into(), true, Some(UndoOp::CloseDoor { target, scope }))
            }
            Action::RemoveStartup(e) => {
                match crate::core::persistence::remove_entry(&e, &self.data_dir.join("quarantine").join("startup")) {
                    Ok(moved) => {
                        self.alerts.push(format!("Removed \"{}\" from {} (undo in ACTIONS \u{2192} HISTORY)", e.name, e.loc.label()), AlertTag::Info);
                        (format!("removed from {}", e.loc.label()), true, Some(UndoOp::RestoreStartup { entry: e, moved_to: moved }))
                    }
                    Err(msg) => (format!("not removed \u{2014} {}", msg), false, None),
                }
            }
            Action::Dismiss { case, fresh } => {
                // A6: count this shape (detection + program + publisher).
                let shape = self.ac_cache.as_ref().and_then(|(_, cs)| cs.iter().find(|c| c.id == case)).and_then(|c| {
                    let kind = field_guide::kind_for_entry(c.guide)?;
                    let p = c.subject.process.clone()?;
                    let publisher = self.records.iter().find(|r| r.process_name.eq_ignore_ascii_case(&p))
                        .filter(|r| r.signed && !r.sig_pending).map(|r| r.signer.clone()).unwrap_or_default();
                    Some((kind.tag(), p, publisher))
                });
                if let Some((tag, p, publisher)) = &shape { self.tuning.note_dismiss(tag, p, publisher); }
                let offered = shape.as_ref().map_or(false, |(tag, p, _)| self.tuning.suggestions().iter()
                    .any(|s| s.tag.eq_ignore_ascii_case(tag) && s.process.eq_ignore_ascii_case(p)));
                self.dismissals.dismiss(&case, fresh);
                (if offered { "taken off the list \u{2014} you've reviewed this kind several times; a rule to stop it is offered in TOOLS \u{2192} TUNING".into() }
                 else { "taken off the list".into() }, true, Some(UndoOp::Restore { case }))
            }
        };
        self.action_history.record(now, what.clone(), outcome.clone(), ok, undo);
        self.action_history.save_if_dirty();
        self.action_view.note = Some((format!("{} \u{2014} {}", what, outcome), ok));
    }

    /// Reverse a recorded action (each undo runs once).
    fn undo_action(&mut self, id: u64) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        // Firewall undos need Administrator — check before using the undo up.
        let needs_admin = self.action_history.recent()
            .find(|r| r.id == id)
            .and_then(|r| r.undo.as_ref())
            .map_or(false, |u| matches!(u, UndoOp::Block(_) | UndoOp::Unblock(_) | UndoOp::OpenDoor { .. } | UndoOp::CloseDoor { .. }
                    | UndoOp::RestoreFeature { .. } | UndoOp::TurnOffFeature { .. })
                || matches!(u, UndoOp::RestoreStartup { entry, .. } if entry.loc.machine_wide()));
        if needs_admin && !self.is_elevated {
            self.action_view.note = Some(("Undo needs Administrator \u{2014} nothing changed".into(), false));
            return;
        }
        let Some(op) = self.action_history.take_undo(id) else { return };
        let what = format!("Undo: {}", op.label());
        let (outcome, ok): (String, bool) = match op {
            UndoOp::Unblock(ip) => { self.fw_worker.submit(FwOp::Unblock, &ip, FwOrigin::Manual); ("requested".into(), true) }
            UndoOp::Block(ip)   => { self.fw_worker.submit(FwOp::Block, &ip, FwOrigin::Manual); ("requested".into(), true) }
            UndoOp::OpenDoor { target, scope } => {
                self.fw_worker.submit_door(FwOp::OpenDoor, target, scope, FwOrigin::Manual);
                ("requested".into(), true)
            }
            UndoOp::CloseDoor { target, .. } if target.cuts_remote_session() && crate::core::door_fix::in_remote_session() =>
                ("not done \u{2014} you're connected through Remote Desktop; closing it would cut you off".into(), false),
            UndoOp::CloseDoor { target, scope } => {
                self.fw_worker.submit_door(FwOp::CloseDoor, target, scope, FwOrigin::Manual);
                ("requested".into(), true)
            }
            UndoOp::RestoreFeature { label, priors } => {
                if self.feature_worker.submit(crate::core::feature_switch::Job::Restore { label, priors }) {
                    ("requested \u{2014} result in ALERTS".into(), true)
                } else { ("the feature worker isn't running \u{2014} nothing changed".into(), false) }
            }
            UndoOp::TurnOffFeature { target, .. } if target.cuts_remote_session() && crate::core::door_fix::in_remote_session() =>
                ("not done \u{2014} you're connected through Remote Desktop; turning it off would cut you off".into(), false),
            UndoOp::TurnOffFeature { target, feature } => {
                if self.feature_worker.submit(crate::core::feature_switch::Job::TurnOff { target, feature }) {
                    ("requested \u{2014} result in ALERTS".into(), true)
                } else { ("the feature worker isn't running \u{2014} nothing changed".into(), false) }
            }
            UndoOp::RestoreMark { ip, prev } => {
                self.table.pending_actions.push(match prev {
                    Some(Classification::Friend) => TableAction::MarkFriend(ip),
                    Some(Classification::Foe) => TableAction::MarkFoe(ip),
                    _ => TableAction::MarkUnknown(ip),
                });
                ("restored".into(), true)
            }
            UndoOp::RemoveAllow { process, ip, remove_policy } => {
                let changed = if remove_policy { self.policy_engine().remove(&process) }
                              else { self.policy_engine().disallow(&process, &ip) };
                self.reevaluate_policy(&process);
                (if changed { "removed".into() } else { "nothing to remove".into() }, true)
            }
            UndoOp::SetDeviceTrust { mac, trusted } => {
                self.lan.set_trusted(&mac, trusted);
                self.lan.save_if_dirty();
                ("done".into(), true)
            }
            UndoOp::DisarmDeception => {
                if self.deception.is_enabled() { self.toggle_deception(); }
                ("disarmed".into(), true)
            }
            UndoOp::SetHostnameLookups(on) => {
                self.set_hostname_lookups(on);
                (if on { "on".into() } else { "off".into() }, true)
            }
            UndoOp::Restore { case } => { self.dismissals.restore(&case); ("back on the list".into(), true) }
            UndoOp::Thaw { pid, .. } => self.thaw_process(pid, "undo"),
            UndoOp::DropTuneRule { tag, process, publisher } => {
                let id = self.tuning.rules().iter()
                    .find(|r| r.tag.eq_ignore_ascii_case(&tag) && r.process == process.to_ascii_lowercase()
                        && r.publisher == publisher.to_ascii_lowercase()).map(|r| r.id);
                match id { Some(id) => { self.tuning.remove(id); ("rule removed".into(), true) } None => ("no such rule".into(), false) }
            }
            UndoOp::ReaddTuneRule { tag, process, publisher } => {
                self.tuning.add_rule(&tag, &process, &publisher, now);
                ("rule restored".into(), true)
            }
            UndoOp::DropPolicy { process } => {
                let changed = self.policy_engine().remove(&process);
                self.reevaluate_policy(&process);
                (if changed { "policy removed".into() } else { "no such policy".into() }, changed)
            }
            UndoOp::ShortenFreeze { pid, minutes } => match self.freezer.shift_thaw(pid, -(minutes as f64) * 60.0, now) {
                Some(t) => (format!("thaws at {} again", fmt_hms(t)), true),
                None => ("nothing to change".into(), false),
            },
            UndoOp::Unreview(id) => {
                self.probation.mark_reviewed(id, false);
                self.probation.save_if_dirty();
                self.ac_cache = None;
                ("back on the list".into(), true)
            }
            UndoOp::RestoreStartup { entry, moved_to } => {
                match crate::core::persistence::restore_entry(&entry, moved_to.as_deref()) {
                    Ok(()) => ("put back".into(), true),
                    Err(e) => (format!("not restored \u{2014} {}", e), false),
                }
            }
        };
        self.action_history.record(now, what.clone(), outcome.clone(), ok, None);
        self.action_history.save_if_dirty();
        self.action_view.note = Some((format!("{} \u{2014} {}", what, outcome), ok));
    }

    /// Open the Field Guide page at `id`, remembering where to come back to.
    fn explain(&mut self, id: &str) {
        self.guide.open(id);
        self.open_guide();
    }

    fn open_guide(&mut self) {
        if self.view != MainView::Guide {
            self.guide_return = Some((self.view, self.bottom_tab));
            self.view = MainView::Guide;
        }
    }

    /// Back to the view (and MONITOR tab) the guide was opened from.
    fn guide_back(&mut self) {
        match self.guide_return.take() {
            Some((v, t)) => { self.view = v; self.bottom_tab = t; }
            None => self.view = MainView::Dashboard,
        }
    }

    /// Take the user to where a Field Guide term appears.
    fn navigate_to(&mut self, p: Place) {
        let tab = match p {
            Place::Dashboard => { self.view = MainView::Dashboard; return; }
            Place::Map       => { self.view = MainView::Map; return; }
            Place::Monitor   => { self.view = MainView::Monitor; return; }
            Place::Alerts    => BottomTab::Alerts,
            Place::Incidents => BottomTab::Incidents,
            Place::Log       => BottomTab::Log,
            Place::Graph     => BottomTab::Graph,
            Place::Devices   => BottomTab::Devices,
            Place::Policy    => BottomTab::Policy,
            Place::Exposure  => BottomTab::Exposure,
        };
        self.view = MainView::Monitor;
        self.bottom_tab = tab;
    }

    /// Write the printable Field Guide next to the other data files.
    fn export_field_guide(&mut self) {
        let path = self.data_dir.join("field_guide.html");
        let when = chrono::Local::now().format("%Y-%m-%d %H:%M").to_string();
        match crate::utils::fsx::write_atomic(&path, field_guide::export_html(&when)) {
            Ok(()) => {
                self.guide.export_note = Some(("saved \u{2192} data\\field_guide.html (path in ALERTS)".to_string(), true));
                self.alerts.push(format!("Field Guide saved to {} \u{2014} open it in any browser to read or print",
                    path.display()), AlertTag::Info);
            }
            Err(e) => {
                self.guide.export_note = Some((format!("export failed: {e}"), false));
                self.alerts.push(format!("Field Guide export to {} failed: {}", path.display(), e), AlertTag::Warn);
            }
        }
    }

    /// A4: gather everything known about `process` into data\\cases\\<time>-<name>.html
    /// (+ .json). Returns the HTML file's path.
    fn write_case_file(&mut self, process: &str, headline: String) -> Result<std::path::PathBuf, String> {
        use crate::core::casefile::{self, CaseConn, CaseFile, CaseFileFacts};
        use crate::core::intent::Intent;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let is_it = |n: &str| n.eq_ignore_ascii_case(process);
        let recs: Vec<&ConnectionRecord> = self.records.iter().filter(|r| is_it(&r.process_name) && r.pid > 4).collect();
        let mut pids: Vec<u32> = recs.iter().map(|r| r.pid).collect();
        pids.sort_unstable();
        pids.dedup();
        // P8: lead with where it came from, when a download mark says so.
        let mut family: Vec<(u32, String)> = recs.first().map(|r| r.spawn_chain.iter().map(|n| (0u32, n.clone())).collect()).unwrap_or_default();
        family.push((pids.first().copied().unwrap_or(0), process.to_string()));
        let headline = match self.download_origin(&family, now) {
            Some(d) => format!("{} {}", field_guide::download_sentence(&d), headline),
            None => headline,
        };
        let mut c = CaseFile {
            generated: chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            headline, program: process.to_string(), pids: pids.clone(), ..Default::default()
        };
        if let Some(r) = recs.first() { c.lineage = r.spawn_chain.clone(); }
        // Every file this name runs from, each with its own facts ("2+ copies").
        let mut paths: Vec<String> = recs.iter().map(|r| r.process_path.clone()).filter(|p| !p.is_empty()).collect();
        paths.sort_by_key(|p| p.to_lowercase());
        paths.dedup_by_key(|p| p.to_lowercase());
        for path in paths.into_iter().take(8) {
            let on: Vec<&&ConnectionRecord> = recs.iter().filter(|r| r.process_path.eq_ignore_ascii_case(&path)).collect();
            let mut fp: Vec<u32> = on.iter().map(|r| r.pid).collect();
            fp.sort_unstable();
            fp.dedup();
            let r = on[0];
            let mut f = CaseFileFacts {
                path: path.clone(), pids: fp,
                signature: if r.sig_pending { "still being checked".into() }
                    else if r.signed { format!("signed by {}", if r.signer.is_empty() { "a verified publisher" } else { &r.signer }) }
                    else { "not signed by any publisher".into() },
                location: self.identity.classify(&path).label().to_string(),
                sha256: self.exe_hash_cache.get(&path).cloned().flatten().unwrap_or_default(),
                ..Default::default()
            };
            if let Some((Some(m), created)) = self.motw_cache.get(&path) {
                if m.from_internet() {
                    let from = if m.host.is_empty() { "the internet".to_string() } else { m.host.clone() };
                    f.download = match created { Some(t) => format!("from {} ({})", from, fmt_when(*t)), None => format!("from {}", from) };
                }
            }
            c.files.push(f);
        }
        c.services = pids.iter().filter_map(|p| self.table.services.get(p)).map(|s| s.full.clone())
            .filter(|s| !s.is_empty()).collect::<Vec<_>>().join("; ");
        for r in recs.iter().filter(|r| r.key.protocol != "UDP" && !r.key.remote_addr.is_empty()).take(200) {
            let host = self.dns_prov.host_of(&r.key.remote_addr).map(str::to_string)
                .or_else(|| self.dns_cache.get(&r.key.remote_addr).filter(|h| !h.is_empty()).cloned())
                .unwrap_or_default();
            let verdict = verdict_word(r.classification, r.evidence.routine).to_string();
            c.connections.push(CaseConn {
                remote: r.key.remote_addr.clone(), host, port: r.key.remote_port, state: r.state.clone(), verdict,
                country: r.geo.display(), network: r.geo.asn.clone(), opened: fmt_when(r.first_seen),
                sent: r.tx_bytes, received: r.rx_bytes,
                intent: match r.intent { Intent::UserDriven => "you were using it when it connected".into(),
                                         Intent::Autonomous => "it connected on its own".into(), Intent::Unknown => String::new() },
                evidence: r.evidence.factors.iter().map(|f| (f.weight, f.text.clone())).collect(),
            });
        }
        c.history = self.conn_log.entries().iter().rev().filter(|e| is_it(&e.process_name)).take(100)
            .map(|e| (fmt_when(e.timestamp), format!("{} {}:{} {} {}", e.protocol, e.remote_addr, e.remote_port, e.state,
                                                     verdict_word(e.classification, false))))
            .collect();
        let lower = process.to_lowercase();
        c.alerts = self.alerts.entries().iter().rev()
            .filter(|a| a.exe.as_deref().map_or(false, is_it) || a.message.to_lowercase().contains(&lower))
            .take(100).map(|a| (a.timestamp.clone(), a.message.clone())).collect();
        c.incidents = self.correlation.ranked().into_iter()
            .filter(|i| i.process == lower || i.members.iter().any(|(_, n)| *n == lower))
            .take(20)
            .map(|i| format!("{} \u{2014} {} \u{2014} {}", i.severity_label(), i.distinct_techniques().join(", "),
                             i.chain.iter().take(6).map(|s| s.detail.clone()).collect::<Vec<_>>().join(" | ")))
            .collect();
        c.actions = self.action_history.recent()
            .filter(|a| a.what.to_lowercase().contains(&lower) || a.outcome.to_lowercase().contains(&lower))
            .take(50).map(|a| (fmt_when(a.ts), format!("{} \u{2014} {}", a.what, a.outcome))).collect();

        let dir = self.data_dir.join("cases");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let stem = casefile::file_stem(process, &chrono::Local::now().format("%Y%m%d-%H%M%S").to_string());
        let html = dir.join(format!("{}.html", stem));
        let result = crate::utils::fsx::write_atomic(&html, casefile::to_html(&c))
            .and_then(|_| crate::utils::fsx::write_atomic(&dir.join(format!("{}.json", stem)), casefile::to_json(&c)));
        casefile::prune_dir(&dir, casefile::MAX_CASE_FILES);
        match result {
            Ok(()) => {
                self.alerts.push(format!("Case file about {} saved to {} \u{2014} open it in any browser to read or print",
                    process, html.display()), AlertTag::Info);
                self.push_toast(format!("\u{1F4C1} Case file saved: {}", html.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()),
                    theme::COLOR_GOLD_BRIGHT, now);
                Ok(html)
            }
            Err(e) => {
                self.alerts.push(format!("Case file about {} could not be saved: {}", process, e), AlertTag::Warn);
                Err(e.to_string())
            }
        }
    }

    fn open_inspect(&mut self, ip: String, process: String, anchor: Option<egui::Pos2>) {
        self.inspect_target = Some((ip, process));
        self.inspect_anchor = anchor;
        self.inspect_reposition = true;
    }

    fn show_inspect_panel(&mut self, ctx: &egui::Context) {
        let (ip, process) = match self.inspect_target.clone() {
            Some(t) => t,
            None => return,
        };
        let geo = self.geo.lookup(&ip);
        let conns: Vec<(String, u16, String)> = self.records.iter()
            .filter(|r| r.key.remote_addr == ip)
            .map(|r| (r.key.local_addr.clone(), r.key.remote_port, r.state.clone()))
            .collect();

        let mut close = false;
        let mut action: Option<TableAction> = None;
        // Placement: next to the target the user clicked (map cluster, graph
        // node, or the mouse for table/log rows), once per open. This used to be
        // `.anchor(RIGHT_TOP, …)`, which pinned EVERY inspect window to the
        // top-right corner and also made it impossible to drag.
        let mut win = egui::Window::new(format!("\u{1F50D} INSPECT: {}", ip))
            .id(egui::Id::new("inspect_panel"))
            .collapsible(false)
            .resizable(false)
            .constrain(true); // keep fully on-screen near window edges
        if self.inspect_reposition {
            self.inspect_reposition = false;
            let target = self.inspect_anchor.take()
                .or_else(|| ctx.input(|i| i.pointer.latest_pos()))
                .unwrap_or_else(|| ctx.screen_rect().center());
            // Just right of / level with the target, so the marker stays visible.
            win = win.current_pos(target + egui::vec2(18.0, -24.0));
        }
        win
            .frame(egui::Frame::window(&ctx.style())
                .fill(egui::Color32::from_rgb(12, 13, 10))
                .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(70, 62, 40)))
                .inner_margin(egui::Margin::same(12.0)))
            .show(ctx, |ui| {
                ui.set_min_width(280.0);
                if !process.is_empty() {
                    ui.label(egui::RichText::new(format!("Process : {}", process))
                        .monospace().size(10.0).color(theme::COLOR_TEXT));
                }
                let flag_cc = geo.country_code.as_str();
                ui.label(egui::RichText::new(format!("Country : {} {}", flag_cc, geo.country_name))
                    .monospace().size(10.0).color(theme::COLOR_TEXT_DIM));
                if !geo.city.is_empty() {
                    ui.label(egui::RichText::new(format!("City    : {}", geo.city))
                        .monospace().size(10.0).color(theme::COLOR_TEXT_DIM));
                }
                if !geo.asn.is_empty() {
                    ui.label(egui::RichText::new(format!("ASN     : {}", geo.asn))
                        .monospace().size(10.0).color(theme::COLOR_TEXT_DIM));
                }
                ui.separator();
                ui.label(egui::RichText::new(format!("Live connections: {}", conns.len()))
                    .monospace().size(9.5).color(theme::P_PHOSPHOR));
                for (local, rport, state) in conns.iter().take(12) {
                    ui.label(egui::RichText::new(format!("  {} \u{2192} :{}  [{}]", local, rport, state))
                        .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
                }
                ui.add_space(8.0);
                // Routed through the same TableActions as every other menu: the
                // buttons used to call only `reclassify_ip`, which recoloured the
                // rows but never persisted the mark (lost on restart) or alerted.
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new("MARK FRIEND").monospace().size(9.0)
                        .color(theme::COLOR_FRIEND)).clicked() {
                        action = Some(TableAction::MarkFriend(ip.clone()));
                    }
                    if ui.button(egui::RichText::new("MARK FOE").monospace().size(9.0)
                        .color(theme::COLOR_FOE)).clicked() {
                        action = Some(TableAction::MarkFoe(ip.clone()));
                    }
                    if ui.button(egui::RichText::new("BLOCK").monospace().size(9.0)
                        .color(egui::Color32::from_rgb(230, 120, 90))).clicked() {
                        action = Some(TableAction::BlockIP(ip.clone()));
                    }
                    if ui.button(egui::RichText::new("COPY IP").monospace().size(9.0)).clicked() {
                        action = Some(TableAction::CopyIP(ip.clone()));
                    }
                    if ui.button(egui::RichText::new("CLOSE").monospace().size(9.0)).clicked() {
                        close = true;
                    }
                });
            });
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) && ctx.memory(|m| m.focused().is_none()) {
            close = true;
        }
        if let Some(a) = action { self.table.pending_actions.push(a); }
        if close { self.inspect_target = None; }
    }

    // ── Toast helper ───────────────────────────────────────────────
    fn push_toast(&mut self, msg: impl Into<String>, color: egui::Color32, now: f64) {
        let id = self.toast_next_id;
        self.toast_next_id += 1;
        self.toasts.push(ToastEntry::new(id, msg, color, now));
        // A burst (scan, blocklist hit storm) used to stack hundreds of
        // overlapping toast Areas up the screen; keep the newest few.
        const MAX_TOASTS: usize = 6;
        if self.toasts.len() > MAX_TOASTS {
            let drop_n = self.toasts.len() - MAX_TOASTS;
            self.toasts.drain(..drop_n);
        }
    }

    fn reclassify_ip(&mut self, ip: &str, cls: Classification) {
        self.records_gen = self.records_gen.wrapping_add(1);
        for rec in &mut self.records {
            if rec.key.remote_addr == ip {
                rec.classification = cls;
            }
        }
        // Keep the history consistent too (LOG tab + MAP draw from the log).
        self.conn_log.reclassify(ip, cls);
    }

    // ── Sparkline tick ─────────────────────────────────────────────

    /// A new set of TCP listeners from the sniffer: name their programs once
    /// (not per frame) and ask the service watcher about their PIDs.
    fn set_listeners(&mut self, l: Vec<crate::core::models::Listener>) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let live: std::collections::HashSet<u32> = l.iter().map(|x| x.pid).collect();
        self.listener_procs.retain(|pid, _| live.contains(pid));
        for &pid in &live {
            if !self.listener_procs.contains_key(&pid) {
                let named = self.resolver.resolve(pid);
                self.listener_procs.insert(pid, named);
            }
            self.services.observe(pid, now);
        }
        self.listeners = l;
        self.exposure_cache = None;
    }

    /// Every door on this machine (EXPOSURE), widest reach first, plus how
    /// many client UDP sockets were left out. Cached per connection change.
    fn exposure_doors(&mut self) -> (std::rc::Rc<Vec<ExposureDoor>>, usize) {
        use crate::core::exposure as ex;
        if let Some((gen, d, n)) = &self.exposure_cache {
            if *gen == self.records_gen { return (d.clone(), *n); }
        }
        let mut doors: Vec<ExposureDoor> = Vec::new();
        let mut index: HashMap<(bool, u16, u32, ex::Reach), usize> = HashMap::new();
        let mut add = |doors: &mut Vec<ExposureDoor>, tcp: bool, addr: &str, port: u16, pid: u32, name: &str, path: &str| {
            let reach = ex::reach_of(addr);
            // One row per door: dual-stack binds (0.0.0.0 + ::) fold together.
            if let Some(&i) = index.get(&(tcp, port, pid, reach)) {
                if !doors[i].addrs.iter().any(|a| a == addr) { doors[i].addrs.push(addr.to_string()); }
                return;
            }
            index.insert((tcp, port, pid, reach), doors.len());
            doors.push(ExposureDoor { reach, tcp, port, addrs: vec![addr.to_string()], pid,
                name: name.to_string(), path: path.to_string(), info: ex::port_info(tcp, port), decoy: false });
        };
        for l in &self.listeners {
            let (name, path) = self.listener_procs.get(&l.pid).cloned()
                .unwrap_or_else(|| (format!("PID:{}", l.pid), String::new()));
            add(&mut doors, true, &l.local_addr, l.local_port, l.pid, &name, &path);
        }
        let mut client_udp = 0usize;
        for r in self.records.iter().filter(|r| r.key.protocol == "UDP" && r.state != "CLOSED") {
            if ex::udp_is_service(r.key.local_port) {
                add(&mut doors, false, &r.key.local_addr, r.key.local_port, r.pid, &r.process_name, &r.process_path);
            } else {
                client_udp += 1;
            }
        }
        for d in doors.iter_mut() { d.decoy = d.tcp && self.deception.is_own_decoy(d.pid, d.port); }
        doors.sort_by(|a, b| a.reach.cmp(&b.reach)
            .then_with(|| a.decoy.cmp(&b.decoy))
            .then_with(|| b.info.map_or(false, |i| i.remote_control).cmp(&a.info.map_or(false, |i| i.remote_control)))
            .then_with(|| b.tcp.cmp(&a.tcp))
            .then_with(|| a.port.cmp(&b.port)));
        let d = std::rc::Rc::new(doors);
        self.exposure_cache = Some((self.records_gen, d.clone(), client_udp));
        (d, client_udp)
    }

    /// EXPOSURE (INTELLIGENCE_BATCH2 G1): what other devices could reach on
    /// this machine — each open port, how far it reaches, what it is for and
    /// which program holds it. Loopback-only doors are folded away by default.
    fn show_exposure_tab(&mut self, ui: &mut egui::Ui) {
        let _span = crate::utils::perf::span("show_exposure_tab"); // TS_PERF=1 only
        use crate::core::exposure::Reach;
        use crate::ui::grid::{self, DataGrid, GridColumn};
        use crate::core::door_fix::{self, Scope, Target};
        let (all, client_udp) = self.exposure_doors();
        // Which doors ThoughtSlayer has closed (its own rules, listed off-thread
        // at most once a minute here) and Windows Firewall's state (≤ 1/min).
        let now_u = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        self.drain_blocked_rules();
        if self.blocked_rules_tick == 0.0 || now_u - self.blocked_rules_tick >= 60.0 {
            self.refresh_blocked_rules(now_u, false);
        }
        self.refresh_fw_state(now_u, 60.0);
        let closed = door_fix::closed(&self.blocked_rules);
        let local_n = all.iter().filter(|d| d.reach == Reach::ThisComputer).count();
        let open: Vec<&ExposureDoor> = all.iter().filter(|d| d.reach.open_to_others()).collect();
        let wide = open.iter().filter(|d| d.reach <= Reach::Everywhere).count();
        // Real remote-access doors only: ThoughtSlayer's own decoys aren't, and
        // neither is one ThoughtSlayer has closed on every network.
        let shut_everywhere = |d: &ExposureDoor| closed.get(&Target::for_door(d.tcp, d.port).key)
            .map_or(false, |s| s.contains(&Scope::Everywhere));
        let remote: Vec<&str> = {
            let mut v: Vec<&str> = open.iter().filter(|d| d.reach <= Reach::Network && !d.decoy && !shut_everywhere(d))
                .filter_map(|d| d.info.filter(|i| i.remote_control).map(|i| i.name)).collect();
            v.dedup();
            v
        };
        let decoys = open.iter().filter(|d| d.decoy).count();
        let fs = theme::FS_SM + 0.5;

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} open port{} other devices could knock on \u{2014} {} on every network",
                open.len(), if open.len() == 1 { "" } else { "s" }, wide))
                .monospace().size(theme::FS_SM).color(theme::P_PHOSPHOR));
            ui.label(egui::RichText::new("\u{2022} Windows Firewall decides who actually gets in (per program and network type)")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let label = if self.exposure_show_local { format!("HIDE THIS-PC-ONLY ({})", local_n) }
                            else { format!("SHOW THIS-PC-ONLY ({})", local_n) };
                if ui.add(egui::Button::new(egui::RichText::new(label).monospace().size(10.0).color(theme::COLOR_TEXT_DIM))
                    .fill(egui::Color32::from_rgb(15, 15, 15))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(50, 45, 30))))
                    .on_hover_text("Ports only programs on this computer can reach (127.0.0.1 / ::1)")
                    .clicked() {
                    self.exposure_show_local = !self.exposure_show_local;
                }
            });
        });
        if !remote.is_empty() {
            ui.label(egui::RichText::new(format!(
                "{} let{} another computer log in or read files ({}) \u{2014} normal if you use {}; right-click a row to close what you don't.",
                remote.len(), if remote.len() == 1 { "s" } else { "" }, remote.join(", "),
                if remote.len() == 1 { "it" } else { "them" }))
                .monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
        }
        if decoys > 0 {
            ui.label(egui::RichText::new(format!(
                "{} of them {} ThoughtSlayer's own DECEPTION decoy{} \u{2014} tripwires, not real services: anything that knocks is caught.",
                decoys, if decoys == 1 { "is" } else { "are" }, if decoys == 1 { "" } else { "s" }))
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        }
        // The last close / reopen result, for 12 s.
        if let Some((msg, ok, at)) = self.door_note.clone() {
            if now_u - at < 12.0 {
                ui.label(egui::RichText::new(msg).monospace().size(theme::FS_XS)
                    .color(if ok { theme::EVIDENCE_POS } else { theme::SEV_HIGH }));
            } else {
                self.door_note = None;
            }
        }
        // Asked first: what closing (or reopening) this door would change.
        if let Some(a) = self.door_confirm.clone() {
            let (target, scope, close, off) = match &a {
                Action::CloseDoor { target, scope } => (target.clone(), *scope, true, false),
                Action::OpenDoor { target, scope } => (target.clone(), *scope, false, false),
                Action::TurnOffFeature { target, .. } => (target.clone(), Scope::Everywhere, false, true),
                _ => (Target::for_door(true, 0), Scope::Public, false, false),
            };
            let impact = if close || off { ac::impact_lines(&a, &self.impact_input(&a)) } else { Vec::new() };
            let cut_off = (close || off) && target.cuts_remote_session() && door_fix::in_remote_session();
            let notes = if close { door_fix::state_notes(scope, &self.fw_state) } else { Vec::new() };
            // Why (the evidence this PC has gathered about the door).
            let evidence_line = (close || off).then(|| crate::core::door_usage::advise(self.door_usage.get(&target.key)).sentence(now_u));
            let elevated = self.is_elevated;
            let mut run = false;
            let mut cancel = false;
            let mut elevate = false;
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(14, 12, 6))
                .stroke(egui::Stroke::new(1.0_f32, theme::SEV_MEDIUM))
                .inner_margin(egui::Margin::symmetric(10.0, 6.0))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(format!("{}?", a.label())).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    if let Some(f) = target.family().filter(|_| close || off) {
                        ui.label(egui::RichText::new(f.why).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    }
                    if let Some(e) = &evidence_line {
                        ui.label(egui::RichText::new(format!("SEEN HERE: {}", e)).monospace().size(theme::FS_XS).color(theme::P_PHOSPHOR));
                    }
                    if !impact.is_empty() {
                        ui.add_space(3.0);
                        ui.label(egui::RichText::new("WHAT IT TOUCHES").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        for line in &impact {
                            ui.label(egui::RichText::new(format!("\u{2022} {}", line)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                        }
                    }
                    ui.label(egui::RichText::new(if close {
                        format!("Blocks inbound {} {} with a Windows Firewall rule named {}{}_\u{2026} \u{2014} undo any time in ACTIONS \u{2192} HISTORY or ALERTS \u{2192} FIREWALL.",
                            target.ports_text(), scope.label(), door_fix::RULE_PREFIX, target.key)
                    } else {
                        a.detail()
                    }).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    for n in &notes {
                        ui.label(egui::RichText::new(format!("\u{25B2} {}", n)).monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
                    }
                    if cut_off {
                        ui.label(egui::RichText::new("You're connected to this PC through Remote Desktop right now \u{2014} closing it would cut you off, so ThoughtSlayer won't. Do it from this PC's own screen.")
                            .monospace().size(theme::FS_XS).color(theme::SEV_CRITICAL));
                    }
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        let can = elevated && !cut_off;
                        let why = if !elevated { "Changing Windows Firewall needs Administrator." } else { "Not from inside a Remote Desktop session." };
                        if ui.add_enabled(can, egui::Button::new(egui::RichText::new(format!("YES \u{2014} {}", a.label()))
                                .monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).fill(egui::Color32::from_rgb(40, 14, 10)))
                            .on_disabled_hover_text(why).clicked() { run = true; }
                        if ui.button(egui::RichText::new("CANCEL").monospace().size(theme::FS_SM)).clicked() { cancel = true; }
                        if !elevated {
                            ui.label(egui::RichText::new("Needs Administrator \u{2014}").monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
                            if ui.button(egui::RichText::new("RESTART AS ADMINISTRATOR").monospace().size(theme::FS_XS)).clicked() { elevate = true; }
                        }
                    });
                });
            if run { self.door_confirm = None; self.run_action(a); }
            if cancel { self.door_confirm = None; }
            if elevate { self.run_action(Action::RestartAsAdmin); }
            ui.add_space(4.0);
        }
        if client_udp > 0 {
            ui.label(egui::RichText::new(format!(
                "{} UDP socket{} in the client range (a program's own outgoing traffic \u{2014} calls, QUIC) not listed.",
                client_udp, if client_udp == 1 { "" } else { "s" }))
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        }
        ui.add_space(2.0);

        // Features ThoughtSlayer turned off: their doors are gone, so they'd
        // otherwise vanish from view. Each goes back exactly as it was.
        let turned_off: Vec<(u64, String, f64)> = self.action_history.recent()
            .filter(|r| !r.undone)
            .filter_map(|r| match &r.undo { Some(UndoOp::RestoreFeature { label, .. }) => Some((r.id, label.clone(), r.ts)), _ => None })
            .collect();
        if !turned_off.is_empty() {
            let mut back_on: Option<u64> = None;
            for (id, label, ts) in &turned_off {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new(format!("\u{1F50C} TURNED OFF  {} \u{2014} {}", label, evidence::age_text(now_u - ts)))
                        .monospace().size(theme::FS_XS).color(theme::EVIDENCE_POS));
                    if ui.small_button(egui::RichText::new("turn back on as it was").monospace().size(theme::FS_XS))
                        .on_hover_text("Puts back exactly what was there before \u{2014} start type, running or not, Remote Desktop's switch. Needs Administrator.")
                        .clicked() { back_on = Some(*id); }
                });
            }
            if let Some(id) = back_on { self.undo_action(id); }
        }

        let rows: Vec<&ExposureDoor> = all.iter().filter(|d| self.exposure_show_local || d.reach.open_to_others()).collect();
        if rows.is_empty() {
            ui.label(egui::RichText::new(if self.listeners.is_empty() && self.records.is_empty() {
                    "Waiting for the first connection-table read\u{2026}" } else { "No open ports reach beyond this PC." })
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            return;
        }
        let cols = [
            GridColumn::new("Reach", 116.0, 0.0).tip("How far the port reaches, from the address it is bound to"),
            GridColumn::new("Port", 86.0, 0.0),
            GridColumn::new("What it is for", 220.0, 1.4),
            GridColumn::new("Program", 200.0, 1.4),
            GridColumn::new("Used by others", 150.0, 0.8)
                .tip("What ThoughtSlayer has seen come through this door \u{2014} which devices, how recently \u{2014} learned on this PC only"),
            GridColumn::new("Bound to", 130.0, 0.8),
            GridColumn::new("PID", 60.0, 0.0).right(),
        ];
        // The evidence and the strong fix for each row, worked out once here
        // (the row painter can't borrow the app).
        use crate::core::door_usage::{self, Suggest};
        let row_info: Vec<(door_usage::Advice, Option<crate::core::feature_switch::Feature>)> = rows.iter().map(|d| {
            let t = Target::for_door(d.tcp, d.port);
            let svcs: Vec<(String, String)> = self.services.for_pid(d.pid).iter()
                .map(|s| (s.name.clone(), s.display.clone())).collect();
            (door_usage::advise(self.door_usage.get(&t.key)),
             crate::core::feature_switch::for_door(&t, &d.path, &svcs))
        }).collect();
        let heights = vec![24.0_f32; rows.len()];
        let icon_px = (16.0 * ui.ctx().pixels_per_point()).round() as u32;
        let mut filter_to: Option<String> = None;
        let mut explain: Option<&'static str> = None;
        let mut door_request: Option<Action> = None;
        let icons = &mut self.table.icons;
        let services = &self.table.services;
        DataGrid::new("exposure_grid", &cols).show(ui, &heights,
            |i| { use std::hash::{Hash, Hasher};
                  let d = rows[i];
                  let mut h = std::collections::hash_map::DefaultHasher::new();
                  (d.tcp, d.port, d.pid, d.reach).hash(&mut h); h.finish() },
            |ui, row| {
                let d = rows[row.idx];
                let p = ui.painter().clone();
                let remote = !d.decoy && d.info.map_or(false, |i| i.remote_control);
                let base = if row.idx % 2 == 1 { egui::Color32::from_rgb(12, 12, 9) } else { egui::Color32::from_rgb(7, 7, 5) };
                let (rfg, rbg) = theme::reach_pill(d.reach);
                let accent = if remote && d.reach <= Reach::Network { theme::SEV_HIGH } else { rbg };
                grid::row_background(&p, row, base, accent, false);
                let c0 = row.cell(0);
                grid::cell_pill(&p, c0, c0.left() + grid::CELL_PAD, d.reach.label(), rfg, rbg);
                grid::cell_text(&p, row.cell(1), &format!("{} {}", if d.tcp { "TCP" } else { "UDP" }, d.port),
                    theme::COLOR_TEXT, fs, false, false);
                // What it's for (+ REMOTE when it lets others in).
                let mut c2 = row.cell(2);
                if remote {
                    c2.min.x = grid::cell_pill(&p, c2, c2.left() + grid::CELL_PAD, "REMOTE", theme::SEV_HIGH,
                        egui::Color32::from_rgb(60, 26, 10)) - 2.0;
                }
                if d.decoy {
                    c2.min.x = grid::cell_pill(&p, c2, c2.left() + grid::CELL_PAD, "DECOY", theme::P_PHOSPHOR,
                        egui::Color32::from_rgb(34, 30, 14)) - 2.0;
                }
                // Closed to other computers by ThoughtSlayer's own firewall rule.
                let target = Target::for_door(d.tcp, d.port);
                let shut = closed.get(&target.key).filter(|_| d.reach.open_to_others());
                if let Some(sc) = shut {
                    let label = if sc.contains(&Scope::Everywhere) { "CLOSED" } else { "CLOSED \u{00B7} PUBLIC" };
                    c2.min.x = grid::cell_pill(&p, c2, c2.left() + grid::CELL_PAD, label, theme::EVIDENCE_POS,
                        egui::Color32::from_rgb(14, 34, 18)) - 2.0;
                }
                let what = d.info.map_or("\u{2014}", |i| i.name);
                grid::cell_text(&p, c2, what, if d.info.is_some() { theme::COLOR_TEXT } else { theme::COLOR_TEXT_DIM }, fs, false, false);
                // Program (+ its icon, + the service it runs).
                let mut c3 = row.cell(3);
                if d.pid > 4 {
                    if let Some(t) = icons.get(ui.ctx(), &d.path, icon_px) {
                        crate::ui::icons::paint(&p, t, c3.left() + grid::CELL_PAD, c3, 16.0);
                    }
                }
                c3.min.x += 20.0;
                let svc = services.get(&d.pid).map(|s| s.label.clone()).unwrap_or_default();
                let unnamed = crate::core::process_resolver::is_placeholder_name(&d.name);
                let text = match (unnamed, svc.is_empty()) {
                    (true, false) => format!("{}  (service)", svc),
                    (false, false) => format!("{}  \u{00B7}  {}", d.name, svc),
                    _ => d.name.clone(),
                };
                grid::cell_text(&p, c3, &text, if unnamed && svc.is_empty() { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT },
                    fs, false, false);
                // What came through it (learned here).
                let (advice, feature) = &row_info[row.idx];
                let learnable = d.reach.open_to_others() && !d.decoy;
                if learnable {
                    let col = match advice {
                        door_usage::Advice::Learning { .. } => theme::COLOR_TEXT_DIM,
                        door_usage::Advice::Unused { .. } => theme::P_PHOSPHOR,
                        door_usage::Advice::OwnNetwork { .. } => theme::COLOR_TEXT,
                        door_usage::Advice::UsedElsewhere { public: true, .. } => theme::SEV_MEDIUM,
                        door_usage::Advice::UsedElsewhere { .. } => theme::COLOR_TEXT,
                    };
                    grid::cell_text(&p, row.cell(4), &advice.short(now_u), col, fs, false, false);
                } else {
                    grid::cell_text(&p, row.cell(4), "\u{2014}", theme::COLOR_TEXT_DIM, fs, false, false);
                }
                grid::cell_text(&p, row.cell(5), &d.addrs.join(", "), egui::Color32::from_rgb(150, 148, 138), fs, false, false);
                grid::cell_text(&p, row.cell(6), &d.pid.to_string(), egui::Color32::from_rgb(150, 148, 138), fs, true, false);
                let tip = format!("{}{}\n{}{}{}", d.reach.plain(),
                    if learnable { format!("\n{}", advice.sentence(now_u)) } else { String::new() },
                    d.info.map_or(String::new(), |i| format!("{} {} is {}.", if d.tcp { "TCP" } else { "UDP" }, d.port, i.name)),
                    if remote { " It lets another computer log in, control this one or read its files." } else { "" },
                    match shut {
                        _ if d.decoy =>
                            "\nThis is one of ThoughtSlayer's own DECEPTION decoys: nothing real listens here, and anything that connects is caught. Disarm DECEPTION on the DASHBOARD to remove it.",
                        Some(sc) if sc.contains(&Scope::Everywhere) =>
                            "\nClosed to other computers on every network by ThoughtSlayer's firewall rule (right-click to reopen).",
                        Some(_) => "\nClosed to other computers on public networks by ThoughtSlayer's firewall rule (right-click to change).",
                        None if d.reach.open_to_others() => "\nRight-click to close it to other computers.",
                        None => "",
                    });
                let resp = row.resp.clone().on_hover_text(tip);
                resp.context_menu(|ui| {
                    ui.label(egui::RichText::new(format!("{} {}  \u{2014}  {}", if d.tcp { "TCP" } else { "UDP" }, d.port, d.reach.label()))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    ui.separator();
                    if ui.button("\u{1F4D6} Explain: EXPOSURE").clicked() { explain = Some("exposure"); ui.close_menu(); }
                    if let Some(pe) = crate::core::field_guide::for_process(&d.name) {
                        if ui.button(format!("\u{1F4D6} About this program: {}", pe.name)).on_hover_text(pe.plain).clicked() {
                            explain = Some(pe.id); ui.close_menu();
                        }
                    }
                    if !unnamed && ui.button(format!("\u{1F50D} Show {}'s connections above", d.name)).clicked() {
                        filter_to = Some(d.name.clone()); ui.close_menu();
                    }
                    if ui.button("Copy port").clicked() { ui.ctx().copy_text(d.port.to_string()); ui.close_menu(); }
                    // Fix it: close the door to other computers (asked first).
                    // A decoy is ours — closing it would only disarm the tripwire.
                    if d.decoy {
                        ui.separator();
                        ui.label(egui::RichText::new("ThoughtSlayer's own DECEPTION decoy \u{2014} disarm DECEPTION on the DASHBOARD to remove it.")
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    } else if d.reach.open_to_others() {
                        ui.separator();
                        ui.label(egui::RichText::new("CLOSE THIS DOOR TO OTHER COMPUTERS").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
                        // The evidence first: what this PC has seen come through it.
                        ui.set_max_width(460.0);
                        ui.add(egui::Label::new(egui::RichText::new(advice.sentence(now_u)).monospace().size(theme::FS_XS)
                            .color(theme::COLOR_TEXT)).wrap());
                        let fam = target.family();
                        let everywhere = shut.map_or(false, |v| v.contains(&Scope::Everywhere));
                        // Which fix the evidence points to (or, still learning, the door's usual default).
                        let rec = advice.suggest();
                        let recommended = |scope: Scope| match rec {
                            Suggest::TurnOff => feature.is_none() && scope == Scope::Everywhere,
                            Suggest::ClosePublic => scope == Scope::Public,
                            Suggest::Default | Suggest::Nothing => false,
                        };
                        let suggested = |scope: Scope| rec == Suggest::Default && fam.map_or(false, |f| f.suggest == scope);
                        for scope in Scope::ALL {
                            let is_closed = shut.map_or(false, |v| v.contains(&scope));
                            if is_closed {
                                if ui.button(format!("\u{21BA} Reopen {} {}", target.name, scope.label()))
                                    .on_hover_text("Removes ThoughtSlayer's block rule; other computers can reach it again if Windows Firewall lets them.")
                                    .clicked() {
                                    door_request = Some(Action::OpenDoor { target: target.clone(), scope });
                                    ui.close_menu();
                                }
                            } else if !everywhere {
                                let tip = match fam {
                                    Some(f) => format!("{}\n\n\u{2022} {}\n\u{2022} {}", f.why, f.stops, f.stays),
                                    None => format!("Blocks other computers from reaching {} on this PC. This PC can still reach it on other computers.",
                                        target.ports_text()),
                                };
                                let mark = if recommended(scope) { "  \u{2605} recommended" } else if suggested(scope) { "  (suggested)" } else { "" };
                                if ui.button(format!("\u{1F6E1} Close {} {}{}", target.name, scope.label(), mark))
                                    .on_hover_text(tip).clicked() {
                                    door_request = Some(Action::CloseDoor { target: target.clone(), scope });
                                    ui.close_menu();
                                }
                            }
                        }
                        // The strong fix: switch the feature itself off (where that's safe).
                        if let Some(f) = feature {
                            ui.separator();
                            let mark = if rec == Suggest::TurnOff { "  \u{2605} recommended" } else { "" };
                            let a = Action::TurnOffFeature { target: target.clone(), feature: f.clone() };
                            if ui.button(format!("\u{1F50C} Turn off {}{}", f.label, mark)).on_hover_text(a.detail()).clicked() {
                                door_request = Some(a);
                                ui.close_menu();
                            }
                        }
                    }
                });
            });
        if let Some(n) = filter_to { self.table.search = n; }
        if let Some(id) = explain { self.explain(id); }
        if let Some(a) = door_request { self.door_confirm = Some(a); }
    }

    /// The host name that resolved to `ip`, from DNS provenance or the rDNS cache.
    fn host_behind(&self, ip: &str) -> Option<String> {
        self.dns_prov.host_of(ip).map(str::to_string)
            .or_else(|| self.dns_cache.get(ip).filter(|h| !h.is_empty()).cloned())
    }

    /// Decide LOLBins that reached Microsoft's cloud before their lookup was
    /// seen. A Microsoft service or a revocation check explains it; customer
    /// content (Blob storage, a VM, SharePoint…), another site, or — once
    /// the lookup had time to arrive — no lookup at all, is FOE. Without DNS
    /// telemetry the service can't be checked, and the row says so.
    fn judge_lolbin_pending(&mut self, now: f64) {
        use crate::core::tracker::{lolbin_destination, LolbinDest};
        if self.lolbin_pending.is_empty() { return; }
        let pending = std::mem::take(&mut self.lolbin_pending);
        for p in pending {
            let host = self.host_behind(&p.key.remote_addr);
            let settled = now - p.first_seen >= evidence::DNS_SETTLE_SECS;
            let (foe, reason) = match (lolbin_destination(host.as_deref()), host.as_deref()) {
                (LolbinDest::Explained(what), Some(h)) => (false, format!("{} reached {} ({})", p.name, h, what)),
                (LolbinDest::CustomerHosted(what), Some(h)) => (true, format!(
                    "lolbin: {} fetched from {} \u{2014} {}, where anyone can host files", p.name, h, what)),
                (_, Some(h)) => (true, format!(
                    "lolbin: {} fetched from {} \u{2014} hosted on Microsoft's cloud, not a Microsoft service", p.name, h)),
                (_, None) if !settled => { self.lolbin_pending.push(p); continue; }
                (_, None) if self.etw.is_available() && self.dns_prov.watched_at(p.first_seen, now) => (true, format!(
                    "lolbin: {} reached a Microsoft-cloud address nothing looked up \u{2014} Azure rents servers to anyone", p.name)),
                (_, None) => (false, format!(
                    "{} reached Microsoft's cloud \u{2014} which service couldn't be checked (name lookups not visible)", p.name)),
            };
            let idx = self.record_map.get(&p.key).copied().filter(|&i| i < self.records.len());
            if let Some(i) = idx {
                let r = &mut self.records[i];
                // Your own mark or a later verdict wins over this rule.
                if !r.verdict_reason.starts_with(LOLBIN_PENDING_PREFIX) { continue; }
                r.verdict_reason = reason.clone();
                if foe { r.classification = Classification::Foe; }
                self.records_gen = self.records_gen.wrapping_add(1);
            }
            if foe {
                // Alert even if the connection already closed (a download is quick).
                self.conn_log.reclassify_latest(&p.key, Classification::Foe);
                // Its other connections carry this in their evidence.
                if p.pid > 4 { self.flagged_pids.insert(p.pid, ("LOLBIN", now)); }
                let msg = format!("{} \u{2192} {}:{} ({})", p.name, p.key.remote_addr, p.key.remote_port, reason);
                self.push_threat_alert(now, msg.clone(), AlertTag::Foe);
                sound::play_foe_alert();
                self.push_toast(format!("\u{26A0} FOE: {}", msg), theme::COLOR_FOE, now);
                #[cfg(target_os = "windows")]
                self.update_tray_tooltip();
            }
            if let Some(i) = idx { self.assess_record(i, now); }
        }
    }

    /// D6: a signed program in a user folder first reached the internet —
    /// read its modules once (background thread).
    fn maybe_scan_sideload(&mut self, pid: u32, path: &str, signed: bool, sig_pending: bool) {
        if pid <= 4 || !signed || sig_pending || path.is_empty() { return; }
        if !self.identity.classify(path).user_writable() { return; }
        self.sideload.request(pid, path);
    }

    /// Raise SIDELOAD for unsigned, system-named DLLs found beside a signed program.
    fn drain_sideload(&mut self, now: f64) {
        for f in self.sideload.drain() {
            let name = identity::exe_name(&f.exe);
            let dll = f.module.rsplit('\\').next().unwrap_or(&f.module).to_string();
            let ip = self.records.iter().find(|r| r.pid == f.pid && !r.key.remote_addr.is_empty()
                    && !crate::utils::net::is_local_ip(&r.key.remote_addr))
                .map(|r| r.key.remote_addr.clone());
            let detail = if f.runtime {
                format!("SIDELOAD: {} (signed) is online running an unsigned copy of the runtime {} from its own folder ({}) \u{2014} \
                         common for portable tools, but not how an installed program ships it", name, dll, f.module)
            } else {
                format!("SIDELOAD: {} is signed, but it is online running an unsigned {} from its own folder ({}) \u{2014} \
                         Windows' own {} lives in System32; a copy beside a signed program is how attackers borrow its name",
                        name, dll, f.module, dll)
            };
            self.emit_signal(SecuritySignal::new(now, f.pid, name.clone(), ip, SignalKind::SideloadEgress, f.severity, detail));
            if f.severity >= 75 {
                self.push_toast(format!("\u{26A0} SIDELOAD: {} loaded an unsigned {}", name, dll), theme::COLOR_FOE, now);
            }
        }
    }

    // ── Tech-support scam guard (P1) ──────────────────────────────

    /// Which remote-control tool `pid` is. Cached per PID; an entry whose
    /// signature wasn't known yet is looked at again after 5 s (so a renamed
    /// copy is recognised by its publisher once the verdict lands).
    fn remote_tool_of(&mut self, pid: u32, now: f64) -> Option<&'static str> {
        if pid <= 4 { return None; }
        if let Some(e) = self.remote_pids.get(&pid) {
            if e.settled || now - e.at < 5.0 { return e.tool; }
        }
        let (name, path) = self.resolver.resolve(pid);
        let named = !crate::core::process_resolver::is_placeholder_name(&name);
        let signing = if path.is_empty() { None } else { self.resolver.cached_signing(&path) };
        let settled = named && (path.is_empty() || signing.is_some());
        let signer = signing.as_ref().filter(|(s, _)| *s).map(|(_, p)| p.as_str());
        let tool = if named { rc::match_tool(if path.is_empty() { &name } else { &path }, signer).map(|t| t.key) } else { None };
        if self.remote_pids.len() >= 4096 && !self.remote_pids.contains_key(&pid) { self.remote_pids.clear(); }
        self.remote_pids.insert(pid, RemotePid { tool, name, path, settled, at: now });
        tool
    }

    /// P1, once a second: which remote-control tools are in a live session on
    /// this side, open and close sessions, and judge each new one once.
    fn tick_remote_control(&mut self, now: f64) {
        if now - self.last_remote_tick < 1.0 { return; }
        self.last_remote_tick = now;
        // Someone dialled straight into a tool. Re-read only when the table
        // changed, or while such a connection is open (to keep it fresh).
        if self.remote_scan_gen != self.records_gen || !self.remote_direct.is_empty() {
            self.remote_scan_gen = self.records_gen;
            let inbound: Vec<(u32, String)> = self.records.iter()
                .filter(|r| r.inbound && r.pid > 4 && r.key.protocol == "TCP" && r.state == "ESTABLISHED"
                    && !r.key.remote_addr.is_empty()
                    && !crate::utils::net::normalize_ip(&r.key.remote_addr).parse::<std::net::IpAddr>()
                        .map_or(true, |a| a.is_loopback() || a.is_unspecified()))
                .map(|r| (r.pid, r.key.remote_addr.clone()))
                .collect();
            for (pid, ip) in inbound {
                if let Some(tool) = self.remote_tool_of(pid, now) { self.remote_direct.insert(tool, (ip, pid, now)); }
            }
            self.remote_direct.retain(|_, (_, _, t)| now - *t < 2.5);
        }
        // Live evidence per tool: a screen stream, else a direct connection.
        let mut live: Vec<(&'static str, rc::Evidence)> = self.remote_meter.active_tools(now).into_iter()
            .filter_map(|t| self.remote_meter.stream(t, now).map(|s| (t, rc::Evidence::Stream(s))))
            .collect();
        for (tool, (ip, _, _)) in &self.remote_direct {
            if !live.iter().any(|(t, _)| t == tool) { live.push((tool, rc::Evidence::Direct(ip.clone()))); }
        }
        for (tool, ev) in live {
            let e = self.remote_episodes.entry(tool).or_insert(RemoteEpisode {
                started: now, last_live: now, evidence: ev.clone(), judged: false, waiting: None,
            });
            e.last_live = now;
            e.evidence = ev;
            for b in self.remote_banners.iter_mut().filter(|b| b.tool == tool && b.note.is_none()) { b.live = true; }
        }
        let unjudged: Vec<&'static str> = self.remote_episodes.iter()
            .filter(|(_, e)| !e.judged).map(|(t, _)| *t).collect();
        for tool in unjudged { self.judge_remote_session(tool, now); }
        // A session quiet for long enough is over; its banner says so.
        let ended: Vec<&'static str> = self.remote_episodes.iter()
            .filter(|(_, e)| now - e.last_live >= rc::SESSION_IDLE_END_SECS)
            .map(|(t, _)| *t).collect();
        for tool in ended {
            self.remote_episodes.remove(tool);
            for b in self.remote_banners.iter_mut().filter(|b| b.tool == tool) { b.live = false; }
        }
    }

    /// Decide a new session once: loud (banner + FOE alert) unless you said
    /// this tool is yours and the copy running now is the one you approved.
    fn judge_remote_session(&mut self, tool: &'static str, now: f64) {
        let Some(t) = rc::tool(tool) else { self.remote_episodes.remove(tool); return };
        let Some(ep) = self.remote_episodes.get(tool) else { return };
        let (started, evidence) = (ep.started, ep.evidence.clone());
        // The tool's program: prefer a process whose file is known.
        let direct_pid = self.remote_direct.get(tool).map(|(_, p, _)| *p);
        let pids: Vec<u32> = self.remote_meter.pids(tool).into_iter().chain(direct_pid).collect();
        let who = pids.iter()
            .filter_map(|p| self.remote_pids.get(p).filter(|r| r.tool == Some(tool)).map(|r| (*p, r)))
            .max_by_key(|(_, r)| (!r.path.is_empty(), r.settled))
            .map(|(p, r)| (p, r.name.clone(), r.path.clone()));
        let (pid, name, path) = who.unwrap_or((pids.first().copied().unwrap_or(0), String::new(), String::new()));
        // Wait (≤ 30 s) for the signature: the approval is scoped to the publisher.
        let signing = if path.is_empty() { None } else { self.resolver.cached_signing(&path) };
        if !path.is_empty() && signing.is_none() {
            let since = match self.remote_episodes.get_mut(tool) { Some(e) => *e.waiting.get_or_insert(now), None => now };
            if now - since < 30.0 {
                self.file_intel.request(&path, false);
                return;
            }
        }
        if let Some(e) = self.remote_episodes.get_mut(tool) { e.judged = true; }
        let (signed, signer) = signing.clone().unwrap_or((false, String::new()));
        let publisher = if signed { signer.trim().to_string() } else { String::new() };
        let prog = if name.is_empty() { format!("{}.exe", t.key) } else { name.clone() };
        let motw = self.motw_cache.get(&path).and_then(|(m, created)| m.clone().filter(|m| m.from_internet()).map(|m| (m, *created)));
        let input = rc::GateInput {
            approved_at: self.tuning.rule_for(rc::TAG, &prog, &publisher, now).map(|r| r.created),
            downloaded_at: motw.as_ref().and_then(|(_, c)| *c),
            first_seen: if signing.is_some() { self.identity.first_seen(&path, signed, &signer) } else { None },
        };
        let gate = rc::gate(&input);
        let first = self.remote_sessions.begin(tool, now);
        let how = match &evidence {
            rc::Evidence::Stream(s) => format!("is sending this computer's screen (about {}/s)", crate::utils::net::format_bytes(s.avg_tx_bps as f64)),
            rc::Evidence::Direct(ip) => format!("has a direct connection in from {}", ip),
        };
        let remote = match &evidence { rc::Evidence::Direct(ip) => Some(ip.clone()), _ => None };
        let signed_by = if publisher.is_empty() {
            if signing.is_some() { "unsigned".to_string() } else { "signature unknown".to_string() }
        } else { format!("signed by {}", publisher) };
        let download = motw.as_ref().map(|(m, c)| {
            let from = if m.host.is_empty() { "the internet".to_string() } else { m.host.clone() };
            match c { Some(c) => format!("; downloaded from {} {}", from, evidence::age_text((now - c).max(0.0))), None => format!("; downloaded from {}", from) }
        }).unwrap_or_default();
        let reason = match &gate {
            rc::Gate::Approved => {
                let detail = format!("REMOTE-CONTROL: {} ({}) {} \u{2014} you said this program is yours", t.label, prog, how);
                self.record_signal(SecuritySignal::new(now, pid, prog, remote, SignalKind::RemoteControl, 25, detail));
                return;
            }
            rc::Gate::NotApproved if first => "its first session on this computer".to_string(),
            rc::Gate::NotApproved => "you haven't said this program is yours".to_string(),
            rc::Gate::NewCopySinceApproval { arrived, approved } => format!(
                "you approved {} {} ago, but this copy arrived {} ago \u{2014} after that",
                t.label, evidence::age_text((now - approved).max(0.0)).trim_end_matches(" ago"),
                evidence::age_text((now - arrived).max(0.0)).trim_end_matches(" ago")),
        };
        let fresh = motw.as_ref().and_then(|(_, c)| *c).map_or(false, |c| now - c < 86_400.0);
        let severity = if fresh || (signing.is_some() && !signed) { 90 } else { 80 };
        let detail = format!(
            "REMOTE-CONTROL: {} ({}, pid {}) {} \u{2014} {}; {}{}. If someone phoned or messaged you and asked you to install it, it's a scam: end it now",
            t.label, prog, pid, how, reason, signed_by, download);
        let sig = SecuritySignal::new(now, pid, prog.clone(), remote, SignalKind::RemoteControl, severity, detail);
        if matches!(gate, rc::Gate::NewCopySinceApproval { .. }) {
            // Your rule covers this program's name + publisher, but not a copy
            // that arrived after you made it — raise past the rule on purpose.
            let msg = format!("[{}] {}", sig.kind.attack_technique(), sig.detail);
            self.push_threat_alert(now, msg, AlertTag::Foe);
            self.record_signal(sig);
        } else {
            self.emit_signal(sig);
        }
        sound::play_foe_alert();
        self.remote_banners.retain(|b| b.tool != tool);
        self.remote_banners.push(RemoteBanner {
            tool, label: t.label, name: prog, path, publisher, evidence, live: true, since: started, shown_at: now, reason, note: None,
        });
        self.remote_banners.truncate(4);
    }

    /// END IT: freeze every process of the tool (until you thaw it — an
    /// automatic thaw would hand the session back). Says what happened.
    fn remote_end_it(&mut self, tool: &'static str) {
        let mut targets: Vec<(u32, String, String)> = self.remote_pids.iter()
            .filter(|(_, r)| r.tool == Some(tool) && !r.name.is_empty())
            .map(|(p, r)| (*p, r.name.clone(), r.path.clone()))
            .collect();
        targets.sort_by_key(|(p, _, _)| *p);
        targets.retain(|(p, _, _)| crate::core::containment::is_running(*p) && self.freezer.get(*p).is_none());
        let label = rc::tool(tool).map_or(tool, |t| t.label);
        let (mut ok, mut failed) = (0usize, Vec::new());
        for (pid, name, path) in targets.iter().take(8).cloned() {
            self.run_action(Action::Freeze { pid, name, path, minutes: 0 });
            match self.action_view.note.take() {
                Some((_, true)) => ok += 1,
                Some((msg, false)) => failed.push(msg),
                None => {}
            }
        }
        let note = if targets.is_empty() {
            (format!("{} isn't running any more \u{2014} the session is over.", label), true)
        } else if failed.is_empty() {
            (format!("Froze {} ({} process{}) \u{2014} the session is cut. It stays frozen until you THAW it in ACTIONS.",
                     label, ok, if ok == 1 { "" } else { "es" }), true)
        } else if ok > 0 {
            (format!("Froze {} of {} {} processes; {} \u{2014} if the session is still on, unplug the network cable or turn off Wi-Fi.",
                     ok, ok + failed.len(), label, failed[0]), false)
        } else {
            (format!("Windows refused to freeze {} ({}). Cut the internet now: unplug the network cable or turn off Wi-Fi, then restart ThoughtSlayer as Administrator.",
                     label, failed[0].trim_start_matches("Freeze ")), false)
        };
        for b in self.remote_banners.iter_mut().filter(|b| b.tool == tool) {
            if note.1 { b.live = false; }
            b.note = Some(note.clone());
        }
    }

    /// "I started this": a rule for the program + its publisher (TOOLS →
    /// TUNING, undoable), and the banner goes.
    fn remote_started_it(&mut self, tool: &'static str) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let Some(i) = self.remote_banners.iter().position(|b| b.tool == tool) else { return };
        let b = self.remote_banners.remove(i);
        self.tuning.add_rule(rc::TAG, &b.name, &b.publisher, now);
        self.tuning.save_if_dirty();
        let who = if b.publisher.is_empty() { b.name.clone() } else { format!("{} ({})", b.name, b.publisher) };
        let what = format!("I started this: {} session", b.label);
        let outcome = format!("sessions of {} won't ask again for 90 days (ACTIONS \u{2192} TOOLS \u{2192} TUNING)", who);
        self.action_history.record(now, what.clone(), outcome.clone(), true,
            Some(UndoOp::DropTuneRule { tag: rc::TAG.to_string(), process: b.name.clone(), publisher: b.publisher.clone() }));
        self.action_history.save_if_dirty();
        self.alerts.push(format!("{} \u{2014} {}", what, outcome), AlertTag::Info);
    }

    /// The hazard banner under the title bar: one line per unanswered
    /// remote-control session, in plain words, with the fix one click away.
    fn show_remote_banner(&mut self, ctx: &egui::Context) {
        if self.remote_banners.is_empty() { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let t = ctx.input(|i| i.time);
        let mut end_it: Option<&'static str> = None;
        let mut started: Option<&'static str> = None;
        let mut explain = false;
        let mut hide: Option<&'static str> = None;
        let mut animate = false;
        egui::TopBottomPanel::top("remote_control_banner")
            .frame(egui::Frame::default().fill(theme::COLOR_FOE_BG).inner_margin(egui::Margin { left: 8.0, right: 10.0, top: 5.0, bottom: 6.0 }))
            .show(ctx, |ui| {
                for b in &self.remote_banners {
                    let row = ui.horizontal(|ui| {
                        ui.add_space(22.0); // the hazard tape, painted below at the row's height
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                // The mark pulses only while the session is live.
                                let a = if b.live { animate = true; 0.55 + 0.45 * (t * 3.0).sin().abs() as f32 } else { 1.0 };
                                let head = if b.live { "\u{26A0} REMOTE CONTROL \u{2014} LIVE" } else { "\u{26A0} REMOTE CONTROL \u{2014} ENDED" };
                                ui.label(egui::RichText::new(head).monospace().strong().size(theme::FS_LG)
                                    .color(theme::SEV_CRITICAL.gamma_multiply(a)));
                                ui.label(egui::RichText::new(format!("since {} \u{00B7} asked because: {}", fmt_hms(b.since), b.reason))
                                    .monospace().size(theme::FS_XS).color(theme::COLOR_GOLD_DIM))
                                    .on_hover_text(if b.path.is_empty() { format!("{} (file location unknown)", b.name) }
                                                   else { format!("The program: {}", b.path) });
                            });
                            ui.label(egui::RichText::new(rc::banner_text(b.label, &b.evidence, b.live))
                                .size(theme::FS_MD).color(theme::COLOR_TEXT));
                            ui.horizontal(|ui| {
                                // A live session means the tool is running; afterwards, look.
                                let running = b.live || self.remote_pids.values().any(|r| r.tool == Some(b.tool));
                                if running && b.note.as_ref().map_or(true, |(_, ok)| !*ok) {
                                    let lbl = if b.live { format!("END IT \u{2014} FREEZE {}", b.label.to_uppercase()) }
                                              else { format!("FREEZE {}", b.label.to_uppercase()) };
                                    if ui.add(egui::Button::new(egui::RichText::new(lbl).monospace().strong().size(theme::FS_SM)
                                        .color(theme::HAZARD_DARK)).fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 20.0)))
                                        .on_hover_text("Pauses every copy of the program and cuts its network (network cut needs Administrator). \
                                                        It stays paused until you THAW it in ACTIONS \u{2014} nothing is deleted.")
                                        .clicked() { end_it = Some(b.tool); }
                                }
                                let left = REMOTE_ARM_SECS - (now - b.shown_at);
                                let armed = left <= 0.0;
                                if !armed { animate = true; }
                                let lbl = if armed { "I STARTED THIS".to_string() } else { format!("I STARTED THIS ({})", left.ceil() as u32) };
                                let who = if b.publisher.is_empty() { b.name.clone() } else { format!("{} signed by {}", b.name, b.publisher) };
                                if ui.add_enabled(armed, egui::Button::new(egui::RichText::new(lbl).monospace().size(theme::FS_SM)
                                    .color(theme::COLOR_TEXT)).fill(theme::COLOR_HEADER).min_size(egui::vec2(0.0, 20.0)))
                                    .on_hover_text(format!("You (not someone on the phone) started this session. {} won't ask again for 90 days; \
                                        a copy downloaded later still will. Undo in ACTIONS \u{2192} HISTORY, or remove the rule in TOOLS \u{2192} TUNING. \
                                        It takes a few seconds to arm so the question is read before it's answered.", who))
                                    .on_disabled_hover_text("Arms in a moment \u{2014} read the warning first.")
                                    .clicked() { started = Some(b.tool); }
                                if ui.add(egui::Button::new(egui::RichText::new("WHAT IS THIS?").monospace().size(theme::FS_SM)
                                    .color(theme::COLOR_GOLD)).frame(false)).clicked() { explain = true; }
                                if let Some((msg, ok)) = &b.note {
                                    ui.label(egui::RichText::new(msg).monospace().size(theme::FS_XS)
                                        .color(if *ok { theme::COLOR_FROZEN } else { theme::SEV_HIGH }));
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.add(egui::Button::new(egui::RichText::new("\u{00D7}").size(theme::FS_LG).color(theme::COLOR_TEXT_DIM)).frame(false))
                                        .on_hover_text("Hide this banner. The alert stays in ACTIONS until you deal with it.")
                                        .clicked() { hide = Some(b.tool); }
                                });
                            });
                        });
                    });
                    // Hazard tape down the left edge, as tall as the message:
                    // the one thing on screen that can't wait.
                    let r = row.response.rect;
                    crate::ui::crt::paint_hazard_tape(ui.painter(),
                        egui::Rect::from_min_max(r.left_top(), egui::pos2(r.left() + 14.0, r.bottom())));
                }
            });
        if animate { ctx.request_repaint_after(std::time::Duration::from_millis(250)); }
        if self.preview_remote_started && started.is_none() {
            if let Some(b) = self.remote_banners.first().filter(|b| now - b.shown_at >= REMOTE_ARM_SECS) {
                started = Some(b.tool);
                self.preview_remote_started = false;
            }
        }
        if let Some(tool) = end_it { self.remote_end_it(tool); }
        if let Some(tool) = started { self.remote_started_it(tool); }
        if explain { self.explain("remote-control"); }
        if let Some(tool) = hide { self.remote_banners.retain(|b| b.tool != tool); }
    }

    // ── Browser-secrets watch (P2) ────────────────────────────────

    /// Drain the file sensor: browser secret stores opened → bursts judged
    /// once their window closes (and the opener's signature is known).
    fn drain_file_events(&mut self, now: f64) {
        for ev in self.file_mon.drain() {
            let dos = match crate::core::secrets_watch::nt_to_dos(&ev.nt_path, &self.device_map) {
                Some(p) => p,
                None => {
                    // A volume that arrived since start: re-read the map (≤ 1 per minute).
                    if now - self.device_map_at > 60.0 {
                        self.device_map = crate::core::secrets_watch::load_device_map();
                        self.device_map_at = now;
                    }
                    match crate::core::secrets_watch::nt_to_dos(&ev.nt_path, &self.device_map) { Some(p) => p, None => continue }
                }
            };
            // P7: an archive made in a staging place waits for an upload.
            if ev.kind == crate::core::etw::FileKind::Archive {
                if crate::core::staging::staging_place(&dos, self.identity.classify(&dos)) {
                    self.staging.note(ev.pid, &dos, now);
                }
                continue;
            }
            let Some(file) = crate::core::secrets_watch::classify_secret(&dos) else { continue };
            let opener = self.secrets_opener(ev.pid, ev.image.as_deref().unwrap_or(""), now);
            self.secrets.observe(file, opener, now);
        }
        if self.secrets.pending() == 0 { return; }
        let mut bursts = std::mem::take(&mut self.secrets);
        let findings = bursts.due(now, |o| self.secrets_opener(o.pid, &o.path.clone(), now));
        self.secrets = bursts;
        for f in findings { self.raise_browser_secrets(f, now); }
    }

    /// What's known about the program behind a file open: its file, signature
    /// (verification requested if missing), folder, download mark, identity
    /// and whether you have a rule for it.
    fn secrets_opener(&mut self, pid: u32, image: &str, now: f64) -> crate::core::secrets_watch::Opener {
        let (name, path) = if !image.is_empty() {
            (identity::exe_name(image), image.to_string())
        } else {
            let (n, p) = self.resolver.resolve(pid);
            if crate::core::process_resolver::is_placeholder_name(&n) { (String::new(), String::new()) } else { (n, p) }
        };
        let signing = if path.is_empty() { None } else {
            match self.resolver.cached_signing(&path) {
                Some(s) => Some(s),
                None => { self.file_intel.request(&path, false); None }
            }
        };
        let (signed, publisher) = match &signing { Some((s, p)) => (Some(*s), if *s { p.clone() } else { String::new() }), None => (None, String::new()) };
        let impostor = signing.as_ref().map_or(false, |(s, p)|
            self.identity.standing(&path, *s, p) == identity::Standing::Impostor);
        let tuned = !name.is_empty() && self.tuning.rule_for(crate::core::secrets_watch::TAG, &name, &publisher, now).is_some();
        crate::core::secrets_watch::Opener {
            pid, name, class: (!path.is_empty()).then(|| self.identity.classify(&path)),
            fresh_download: !path.is_empty() && self.fresh_download(&path, now),
            path, signed, publisher, impostor, tuned,
        }
    }

    /// A program other than the browser read its secret stores. Until the
    /// §0.3 survey of this machine is recorded, findings stay on the signal
    /// bus (correlation, INCIDENTS) without an alert of their own.
    fn raise_browser_secrets(&mut self, f: crate::core::secrets_watch::Finding, now: f64) {
        let online = self.records.iter()
            .filter(|r| r.pid == f.pid && f.pid > 4 && !r.inbound && !r.key.remote_addr.is_empty()
                && !crate::utils::net::is_local_ip(&r.key.remote_addr))
            .map(|r| r.key.remote_addr.clone()).next();
        let (severity, detail) = match &online {
            Some(ip) => ((f.severity + 10).min(100), format!("{}; it is also connected to {}", f.detail, ip)),
            None => (f.severity, f.detail.clone()),
        };
        let prog = if f.program.is_empty() { "unknown".to_string() } else { f.program.clone() };
        let sig = SecuritySignal::new(now, f.pid, prog, online, SignalKind::BrowserSecrets, severity, detail);
        self.record_signal(sig);
    }

    // ── IS MY COMPUTER OK? (U1) ───────────────────────────────────

    /// Answer "is my computer OK?" from what's already known, show it on
    /// ACTIONS → CHECK, and remember it for "since your last check".
    fn run_safety_check(&mut self, shown_at: f64) {
        use crate::core::safety_check::{self as sc, CheckInputs, Door};
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let since = self.last_check.last.as_ref().map(|l| l.at);
        let from = since.unwrap_or_else(|| {
            // First check: count from the start of today (local).
            use chrono::{Local, TimeZone};
            Local::now().date_naive().and_hms_opt(0, 0, 0)
                .and_then(|d| Local.from_local_datetime(&d).single()).map_or(now - 86_400.0, |d| d.timestamp() as f64)
        });
        let cases = self.action_cases();
        let top_concerns: Vec<String> = cases.iter()
            .filter(|c| !self.dismissals.hides(c) && c.concern >= field_guide::Concern::Medium)
            .map(|c| c.title.clone()).take(3).collect();
        let firsts = self.firsts.since(from);
        let new_programs: Vec<(f64, String)> = firsts.iter()
            .filter(|f| f.kind == FirstKind::Program)
            .map(|f| (f.ts, f.key.strip_prefix("prog|").unwrap_or(&f.key).to_string())).collect();
        let roads_changes: Vec<String> = firsts.iter()
            .filter(|f| f.kind == FirstKind::RoadsOut).map(|f| f.text.clone()).collect();
        let mut new_startups: Vec<String> = firsts.iter()
            .filter(|f| f.kind == FirstKind::Startup)
            .map(|f| f.key.split('|').nth(1).unwrap_or(&f.key).to_string()).collect();
        new_startups.dedup();
        let (doors, _) = self.exposure_doors();
        // A door ThoughtSlayer closed on every network isn't remote access anymore.
        let closed = crate::core::door_fix::closed(&self.blocked_rules);
        let doors: Vec<Door> = doors.iter().filter(|d| d.reach.open_to_others()).map(|d| {
            let proto = if d.tcp { "TCP" } else { "UDP" };
            let what = d.info.map(|i| format!("{}, ", i.name)).unwrap_or_default();
            let shut = closed.get(&crate::core::door_fix::Target::for_door(d.tcp, d.port).key)
                .map_or(false, |s| s.contains(&crate::core::door_fix::Scope::Everywhere));
            Door { key: format!("{} {} {}", proto, d.port, d.name.to_ascii_lowercase()),
                   label: format!("{}{} {} \u{2014} {}", what, proto, d.port, d.name),
                   remote_access: d.info.map_or(false, |i| i.remote_control) && !shut,
                   decoy: d.decoy }
        }).collect();
        let frozen: Vec<String> = self.freezer.list().iter()
            .map(|f| format!("{} ({})", f.name, f.remaining(now))).collect();
        let remote_sessions: Vec<(String, f64)> = self.remote_sessions.history().into_iter()
            .filter(|(_, r)| r.last_session > from).map(|(t, r)| (t.label.to_string(), r.last_session)).collect();
        let inputs = CheckInputs {
            now, last: self.last_check.last.clone(),
            elevated: self.is_elevated, etw: self.etw.is_available(), file_watch: self.file_mon.is_available(),
            intel_lists: self.tracker.blocklist_entries(),
            intel_stale: self.tracker.threat_intel.as_deref().and_then(|t| t.oldest_file_age_days()).map_or(false, |d| d > 30.0),
            foes: self.records.iter().filter(|r| r.classification == Classification::Foe).count(),
            incidents: self.correlation.len(),
            incidents_multi: self.correlation.multistage_count(),
            threat_alerts: self.alerts.threat_count(),
            top_concerns, new_programs, roads_changes, new_startups, doors, frozen, remote_sessions,
        };
        let report = sc::safety_check(&inputs);
        self.last_check.save(sc::remember(&inputs));
        self.action_view.set_check(report, shown_at);
        self.view = MainView::Actions;
    }

    // ── Field Guide: seen on your machine (U8) ────────────────────

    /// The real occurrences of Field Guide entry `id` on this machine:
    /// detections (last alert, quiet signals), programs (live processes and
    /// their services), connection states (live counts), ports (open doors).
    /// None when it was never seen here — the guide pads nothing.
    fn seen_here(&mut self, id: &'static str) -> Option<crate::ui::field_guide::SeenHere> {
        use crate::ui::field_guide::{SeenGo, SeenHere};
        use field_guide::Category;
        let e = field_guide::get(id)?;
        let mut lines: Vec<String> = Vec::new();
        let mut go: Option<SeenGo> = None;
        let clip = |s: &str, n: usize| if s.chars().count() > n { format!("{}\u{2026}", s.chars().take(n).collect::<String>()) } else { s.to_string() };

        // Alerts that this entry explains (detections, alert levels, verdicts).
        let hits: Vec<&crate::ui::alerts::AlertEntry> = self.alerts.entries().iter().filter(|a| a.guide == id).collect();
        if let Some(last) = hits.last() {
            let times = if hits.len() > 1 { format!(" ({} times this session)", hits.len()) } else { String::new() };
            lines.push(format!("Last alert at {}{}: {}", last.timestamp, times, clip(&last.message, 180)));
            go = Some(SeenGo::Place(Place::Alerts));
        }
        // Detections recorded quietly on the signal bus (no alert of their own).
        if let Some(kind) = field_guide::kind_for_entry(id) {
            let sigs: Vec<&SecuritySignal> = self.signals.iter().filter(|s| s.kind == kind).collect();
            if hits.is_empty() {
                if let Some(s) = sigs.last() {
                    lines.push(format!("Noted {} without an alert (quiet by design, still counted in incidents) \u{2014} last at {}: {}",
                        if sigs.len() == 1 { "once".to_string() } else { format!("{} times", sigs.len()) },
                        fmt_hms(s.ts), clip(&s.detail, 160)));
                    go = Some(SeenGo::Place(Place::Incidents));
                }
            }
        }
        match e.category {
            Category::Program => {
                let recs: Vec<&ConnectionRecord> = self.records.iter()
                    .filter(|r| field_guide::for_process(&r.process_name).map(|x| x.id) == Some(id)).collect();
                if !recs.is_empty() {
                    let mut names: Vec<String> = recs.iter().map(|r| r.process_name.clone()).collect();
                    names.sort_by_key(|n| n.to_ascii_lowercase());
                    names.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
                    let mut pids: Vec<u32> = recs.iter().map(|r| r.pid).collect();
                    pids.sort_unstable();
                    pids.dedup();
                    let shown: Vec<String> = pids.iter().take(6).map(|p| p.to_string()).collect();
                    let more = if pids.len() > 6 { format!(" +{}", pids.len() - 6) } else { String::new() };
                    lines.push(format!("Running now: {} \u{2014} {} with {} (PID {}{}).",
                        names.join(", "),
                        if pids.len() == 1 { "1 process".to_string() } else { format!("{} processes", pids.len()) },
                        if recs.len() == 1 { "1 connection".to_string() } else { format!("{} connections", recs.len()) },
                        shown.join(", "), more));
                    let mut svcs: Vec<String> = pids.iter().filter_map(|p| self.services.map().get(p))
                        .flat_map(|v| v.iter().map(|s| if s.display.is_empty() { s.name.clone() } else { s.display.clone() }))
                        .collect();
                    svcs.sort();
                    svcs.dedup();
                    if !svcs.is_empty() {
                        let n = svcs.len();
                        let list: Vec<String> = svcs.into_iter().take(8).collect();
                        lines.push(format!("Services inside: {}{}.", list.join(", "), if n > 8 { format!(" and {} more", n - 8) } else { String::new() }));
                    }
                    go = Some(SeenGo::Program(names[0].clone()));
                }
            }
            Category::State => {
                let n = self.records.iter().filter(|r| field_guide::for_state(&r.state).map(|x| x.id) == Some(id)).count();
                if n > 0 {
                    lines.push(format!("Right now: {} in this state.", if n == 1 { "1 connection".to_string() } else { format!("{} connections", n) }));
                    go = Some(SeenGo::Place(Place::Monitor));
                }
            }
            _ => {}
        }
        // Doors: the port and exposure terms (and listening) name the real ones.
        if matches!(id, "port" | "exposure" | "state-listen" | "listen") {
            let (doors, _) = self.exposure_doors();
            let open: Vec<&ExposureDoor> = doors.iter().filter(|d| d.reach.open_to_others()).collect();
            if !open.is_empty() {
                let sample: Vec<String> = open.iter().take(3).map(|d| {
                    let what = if d.tcp && self.deception.is_own_decoy(d.pid, d.port) { "a DECEPTION decoy".to_string() }
                               else { d.info.map(|i| i.name.to_string()).unwrap_or_else(|| "a service".to_string()) };
                    format!("{} is listening on {} {} ({}, PID {})", d.name, if d.tcp { "TCP" } else { "UDP" }, d.port, what, d.pid)
                }).collect();
                lines.push(format!("{} open to other machines right now \u{2014} e.g. {}.",
                    if open.len() == 1 { "1 door is".to_string() } else { format!("{} doors are", open.len()) }, sample.join("; ")));
                go = Some(SeenGo::Place(Place::Exposure));
            }
        }
        (!lines.is_empty()).then_some(SeenHere { lines, go })
    }

    // ── Clipboard swap guard (P3) ─────────────────────────────────

    /// Clipboard bursts → the swap gate → banner + alert. The full address is
    /// never kept past the swap window (or 60 s on a banner, for copy-back).
    fn drain_clipboard(&mut self, now: f64) {
        for ev in self.clip_watch.drain() {
            if let Some(f) = self.clip_guard.observe(ev) { self.raise_clipper(f, now); }
        }
        self.clip_guard.expire(now);
        for b in self.clip_banners.iter_mut() {
            if now - b.shown_at > crate::core::clipboard_guard::RESTORE_SECS { b.original = None; }
        }
    }

    fn raise_clipper(&mut self, f: crate::core::clipboard_guard::SwapFinding, now: f64) {
        let name = if f.writer_path.is_empty() { String::new() } else { identity::exe_name(&f.writer_path) };
        let publisher = if f.writer_path.is_empty() { String::new() } else {
            match self.resolver.cached_signing(&f.writer_path) {
                Some((true, p)) => p,
                Some(_) => String::new(),
                None => { self.file_intel.request(&f.writer_path, false); String::new() }
            }
        };
        let who = if f.writer_pid == 0 { "a program that hid itself (the clipboard has no owner)".to_string() }
                  else if name.is_empty() { format!("a program Windows wouldn't name (pid {})", f.writer_pid) }
                  else { format!("{} (pid {})", name, f.writer_pid) };
        let detail = match &f.from {
            Some(from) => format!("CLIPPER: {} replaced the {} address you copied ({}) with a different one ({}) a moment later \u{2014} don't paste it; check the address at the source",
                who, f.kind.label(), from, f.to),
            None => format!("CLIPPER: {} put a {} address ({}) on your clipboard the instant you copied something \u{2014} before anything could read your copy",
                who, f.kind.label(), f.to),
        };
        let prog = if name.is_empty() { "unknown".to_string() } else { name.clone() };
        let quiet = !name.is_empty() && self.tuning.rule_for(SignalKind::ClipboardSwap.tag(), &name, &publisher, now).is_some();
        self.emit_signal(SecuritySignal::new(now, f.writer_pid, prog, None, SignalKind::ClipboardSwap, f.severity, detail));
        if quiet { return; }
        sound::play_foe_alert();
        self.clip_banners.retain(|b| b.writer_pid != f.writer_pid);
        self.clip_banners.push(ClipBanner {
            kind: f.kind.label(), from: f.from.clone(), to: f.to.clone(), original: f.original.clone(),
            writer_pid: f.writer_pid, name, path: f.writer_path.clone(), publisher, shown_at: now, note: None,
        });
        self.clip_banners.truncate(3);
    }

    /// The clipper banner: what happened, in plain words, and the three
    /// things to do — freeze it, get your address back, or say it's yours.
    fn show_clip_banner(&mut self, ctx: &egui::Context) {
        if self.clip_banners.is_empty() { return; }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let mut freeze: Option<usize> = None;
        let mut copy: Option<usize> = None;
        let mut mine: Option<usize> = None;
        let mut explain = false;
        let mut hide: Option<usize> = None;
        let mut ticking = false;
        egui::TopBottomPanel::top("clipper_banner")
            .frame(egui::Frame::default().fill(theme::COLOR_FOE_BG).inner_margin(egui::Margin { left: 8.0, right: 10.0, top: 5.0, bottom: 6.0 }))
            .show(ctx, |ui| {
                for (i, b) in self.clip_banners.iter().enumerate() {
                    let row = ui.horizontal(|ui| {
                        ui.add_space(22.0);
                        ui.vertical(|ui| {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("\u{26A0} CLIPBOARD SWAPPED").monospace().strong().size(theme::FS_LG).color(theme::SEV_CRITICAL));
                                ui.label(egui::RichText::new(format!("{} \u{00B7} {}", fmt_hms(b.shown_at), b.kind)).monospace().size(theme::FS_XS).color(theme::COLOR_GOLD_DIM))
                                    .on_hover_text(if b.path.is_empty() { "The program is unknown.".to_string() } else { format!("The program: {}", b.path) });
                            });
                            let who = if b.writer_pid == 0 { "A program that hid itself".to_string() }
                                      else if b.name.is_empty() { format!("A program (pid {})", b.writer_pid) } else { b.name.clone() };
                            let text = match &b.from {
                                Some(from) => format!("You copied a {} address ({}). {} replaced it with a different one ({}) a moment later. \
                                                       Don't paste it \u{2014} check the address at the source, character by character.", b.kind, from, who, b.to),
                                None => format!("{} put a {} address ({}) on your clipboard the instant you copied something. \
                                                 If you're about to pay, copy the address again and compare every character.", who, b.kind, b.to),
                            };
                            ui.label(egui::RichText::new(text).size(theme::FS_MD).color(theme::COLOR_TEXT));
                            ui.horizontal(|ui| {
                                if b.writer_pid > 4 && b.note.as_ref().map_or(true, |(_, ok)| !*ok) && !b.name.is_empty() {
                                    if ui.add(egui::Button::new(egui::RichText::new(format!("FREEZE {}", b.name.to_uppercase())).monospace().strong()
                                        .size(theme::FS_SM).color(theme::HAZARD_DARK)).fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 20.0)))
                                        .on_hover_text("Pauses the program and cuts its network (needs Administrator) until you THAW it in ACTIONS \u{2014} so it can't swap again.")
                                        .clicked() { freeze = Some(i); }
                                }
                                if b.original.is_some() {
                                    ticking = true;
                                    let left = (crate::core::clipboard_guard::RESTORE_SECS - (now - b.shown_at)).max(0.0).ceil() as u32;
                                    if ui.add(egui::Button::new(egui::RichText::new(format!("COPY THE ADDRESS YOU MEANT ({} s)", left)).monospace()
                                        .size(theme::FS_SM).color(theme::COLOR_TEXT)).fill(theme::COLOR_HEADER).min_size(egui::vec2(0.0, 20.0)))
                                        .on_hover_text("Puts the address you copied back on the clipboard. Freeze the program first, or it may swap it again. \
                                                        It's kept in memory only for a minute, never saved.")
                                        .clicked() { copy = Some(i); }
                                }
                                if !b.name.is_empty() {
                                    if ui.add(egui::Button::new(egui::RichText::new("IT'S MY CLIPBOARD TOOL").monospace().size(theme::FS_SM)
                                        .color(theme::COLOR_TEXT_DIM)).fill(theme::COLOR_BG_ALT).min_size(egui::vec2(0.0, 20.0)))
                                        .on_hover_text("A clipboard manager or sync tool you use. CLIPPER stays quiet for this program (and publisher) for 90 days \u{2014} undo in HISTORY.")
                                        .clicked() { mine = Some(i); }
                                }
                                if ui.add(egui::Button::new(egui::RichText::new("WHAT IS THIS?").monospace().size(theme::FS_SM)
                                    .color(theme::COLOR_GOLD)).frame(false)).clicked() { explain = true; }
                                if let Some((msg, ok)) = &b.note {
                                    ui.label(egui::RichText::new(msg).monospace().size(theme::FS_XS)
                                        .color(if *ok { theme::COLOR_FROZEN } else { theme::SEV_HIGH }));
                                }
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if ui.add(egui::Button::new(egui::RichText::new("\u{00D7}").size(theme::FS_LG).color(theme::COLOR_TEXT_DIM)).frame(false))
                                        .on_hover_text("Hide this banner. The alert stays in ACTIONS.").clicked() { hide = Some(i); }
                                });
                            });
                        });
                    });
                    let r = row.response.rect;
                    crate::ui::crt::paint_hazard_tape(ui.painter(),
                        egui::Rect::from_min_max(r.left_top(), egui::pos2(r.left() + 14.0, r.bottom())));
                }
            });
        if ticking { ctx.request_repaint_after(std::time::Duration::from_millis(500)); }
        if let Some(i) = copy {
            if let Some(addr) = self.clip_banners.get_mut(i).and_then(|b| b.original.take()) {
                ctx.copy_text(addr);
                if let Some(b) = self.clip_banners.get_mut(i) { b.note = Some(("the address you copied is back on the clipboard \u{2014} still compare it before paying".into(), true)); }
            }
        }
        if let Some(i) = freeze {
            let (pid, name, path) = { let b = &self.clip_banners[i]; (b.writer_pid, b.name.clone(), b.path.clone()) };
            self.run_action(Action::Freeze { pid, name, path, minutes: 0 });
            let note = self.action_view.note.take().unwrap_or_else(|| ("done".into(), true));
            if let Some(b) = self.clip_banners.get_mut(i) { b.note = Some(note); }
        }
        if let Some(i) = mine {
            let b = self.clip_banners.remove(i);
            let tag = SignalKind::ClipboardSwap.tag();
            self.tuning.add_rule(tag, &b.name, &b.publisher, now);
            self.tuning.save_if_dirty();
            let what = format!("It's my clipboard tool: {}", b.name);
            let outcome = format!("CLIPPER quiet for {} for 90 days (ACTIONS \u{2192} TOOLS \u{2192} TUNING)",
                if b.publisher.is_empty() { b.name.clone() } else { format!("{} ({})", b.name, b.publisher) });
            self.action_history.record(now, what.clone(), outcome.clone(), true,
                Some(UndoOp::DropTuneRule { tag: tag.to_string(), process: b.name.clone(), publisher: b.publisher.clone() }));
            self.action_history.save_if_dirty();
            self.alerts.push(format!("{} \u{2014} {}", what, outcome), AlertTag::Info);
        }
        if explain { self.explain("clipper"); }
        if let Some(i) = hide { if i < self.clip_banners.len() { self.clip_banners.remove(i); } }
    }

    // ── Camera / microphone watch (P4) ────────────────────────────

    /// The newest in-use set from the registry watch, then — once a second,
    /// only while something is in use — the LISTENING gate.
    fn tick_capture(&mut self, now: f64) {
        if let Some(set) = self.capture.drain() {
            // A capture that ended may be judged again next time it starts.
            self.capture_reported.retain(|k| set.iter().any(|u| format!("{}|{}", u.app.to_ascii_lowercase(), u.since as i64) == *k));
            self.capture_now = set;
            self.capture_gen = u64::MAX;
        }
        if self.capture_now.is_empty() { if !self.capture_pids.is_empty() { self.capture_pids.clear(); } return; }
        if now - self.last_capture_tick < 1.0 { return; }
        self.last_capture_tick = now;
        // Which running programs (with connections) are the capturing ones.
        if self.capture_gen != self.records_gen {
            self.capture_gen = self.records_gen;
            let pids: std::collections::HashSet<u32> = self.records.iter().filter(|r| r.pid > 4 && !r.process_path.is_empty())
                .filter(|r| self.capture_now.iter().any(|u| capture_matches(u, &r.process_path)))
                .map(|r| r.pid).collect();
            self.capture_meter.retain(&pids);
            self.capture_pids = pids;
        }
        let pids: Vec<u32> = self.capture_pids.iter().copied().collect();
        for pid in pids {
            let Some(r) = self.records.iter().find(|r| r.pid == pid) else { continue };
            let (name, path) = (r.process_name.clone(), r.process_path.clone());
            let Some(u) = self.capture_now.iter().find(|u| capture_matches(u, &path)).cloned() else { continue };
            let key = format!("{}|{}", u.app.to_ascii_lowercase(), u.since as i64);
            if self.capture_reported.contains(&key) { continue; }
            let upload = self.capture_meter.upload(pid, now);
            if upload.is_none() { continue; } // the cheap condition first
            let signed = self.resolver.cached_signing(&path).map(|(s, _)| s);
            if signed.is_none() { self.file_intel.request(&path, false); }
            let case = crate::core::capture_watch::CaptureCase {
                exe: name.clone(), signed, fresh_download: self.fresh_download(&path, now),
                visible_window: !window_titles(pid).is_empty(),
                input_ago: crate::core::intent::last_input(pid, &name).map(|t| (now - t).max(0.0)),
                upload,
            };
            let Some((severity, why)) = crate::core::capture_watch::judge(&case) else { continue };
            if self.capture_reported.len() > 256 { self.capture_reported.clear(); }
            self.capture_reported.insert(key);
            let what = u.cap.label();
            let detail = format!("LISTENING: {} (pid {}) has been using the {} since {} \u{2014} {}{}",
                name, pid, what, fmt_hms(u.since), why.join(", "),
                if u.cap == crate::core::capture_watch::Capability::Camera { " (T1125 Video Capture)" } else { "" });
            let ip = self.records.iter().find(|r| r.pid == pid && !r.inbound && !r.key.remote_addr.is_empty()
                && !crate::utils::net::is_local_ip(&r.key.remote_addr)).map(|r| r.key.remote_addr.clone());
            self.emit_signal(SecuritySignal::new(now, pid, name.clone(), ip, SignalKind::CaptureUpload, severity, detail));
            self.push_toast(format!("\u{26A0} LISTENING: {} is using the {} and sending data", name, what), theme::COLOR_FOE, now);
            sound::play_foe_alert();
        }
    }

    // ── Installed itself and phones home (P5) ─────────────────────

    /// New startup entries (from the change-driven watch) → NEW TODAY, and a
    /// pending join: raised only if the program is interesting AND reached
    /// the internet within 10 minutes of the entry appearing.
    fn tick_persist(&mut self, now: f64) {
        use crate::core::persistence as ps;
        if let Some(snap) = self.persist_watch.drain() {
            let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
            for e in self.persist_base.apply(&snap.entries, snap.view) {
                let target = ps::parse_command(&e.data, &sys, |n| std::env::var(n).ok());
                let exe = identity::exe_name(&target.exe);
                let what = if exe.is_empty() { e.name.clone() } else { exe.clone() };
                self.firsts.note(FirstKind::Startup, format!("start|{}|{}", what, e.key()),
                    format!("{} was set to start with Windows ({})", what, e.loc.label()), now);
                if target.exe.is_empty() { continue; } // an unresolvable shortcut: noted, not judged
                if self.persist_pending.len() >= 64 { self.persist_pending.remove(0); }
                self.persist_pending.push(PersistPending { entry: e, target, appeared: now });
            }
        }
        if self.persist_pending.is_empty() || now - self.last_persist_tick < 1.0 { return; }
        self.last_persist_tick = now;
        let pending = std::mem::take(&mut self.persist_pending);
        for p in pending {
            let exe_facts = self.file_facts(&p.target.exe, now);
            let payload_facts = p.target.payload.as_deref().or(p.entry.dll.as_deref()).map(|f| self.file_facts(f, now));
            // Signatures still arriving: wait (≤ 2 min).
            let waiting = exe_facts.signed.is_none() || payload_facts.as_ref().map_or(false, |f| f.signed.is_none() && f.class.is_some());
            if waiting && now - p.appeared < 120.0 { self.persist_pending.push(p); continue; }
            let mut t = p.target.clone();
            if t.payload.is_none() { t.payload = p.entry.dll.clone(); }
            let why = ps::interesting(&t, &exe_facts, payload_facts.as_ref());
            if why.is_empty() { continue; }
            match self.public_contact(&p.target.exe, p.appeared) {
                Some((ip, at)) => self.raise_persist(&p, &exe_facts, why, ip, at, now),
                None if now - p.appeared < ps::JOIN_SECS => self.persist_pending.push(p),
                None => {}
            }
        }
    }

    /// What's known about one file (signature requested if missing).
    fn file_facts(&mut self, path: &str, now: f64) -> crate::core::persistence::FileFacts {
        let exists = !path.is_empty() && std::path::Path::new(path).exists();
        let signing = if exists { self.resolver.cached_signing(path) } else { None };
        if exists && signing.is_none() { self.file_intel.request(path, false); }
        let (standing, established) = match &signing {
            Some((s, signer)) => { let (st, est, _) = self.identity.standing_info(path, *s, signer, now); (Some(st), est) }
            None => (None, false),
        };
        crate::core::persistence::FileFacts {
            signed: signing.map(|(s, _)| s),
            class: (!path.is_empty()).then(|| self.identity.classify(path)),
            fresh: exists && self.fresh_download(path, now),
            impostor: standing == Some(identity::Standing::Impostor),
            established,
        }
    }

    /// A public outbound connection by the program at `exe` within the join
    /// window around `at`: (remote, when).
    fn public_contact(&self, exe: &str, at: f64) -> Option<(String, f64)> {
        let w = crate::core::persistence::JOIN_SECS;
        let public = |ip: &str| !ip.is_empty() && !crate::utils::net::is_local_ip(ip);
        // Live: opened within the window, or already open and still in use then.
        if let Some(r) = self.records.iter()
            .filter(|r| r.process_path.eq_ignore_ascii_case(exe) && !r.inbound && public(&r.key.remote_addr))
            .find(|r| (r.first_seen - at).abs() <= w || (r.first_seen <= at && r.last_seen >= at - w))
        {
            return Some((r.key.remote_addr.clone(), r.first_seen));
        }
        let name = identity::exe_name(exe);
        self.conn_log.entries().iter().rev()
            .find(|e| e.process_name.eq_ignore_ascii_case(&name) && public(&e.remote_addr) && (e.timestamp - at).abs() <= w)
            .map(|e| (e.remote_addr.clone(), e.timestamp))
    }

    fn raise_persist(&mut self, p: &PersistPending, facts: &crate::core::persistence::FileFacts, why: Vec<String>,
                     ip: String, contact: f64, now: f64) {
        let exe = identity::exe_name(&p.target.exe);
        let severity = if facts.signed == Some(false) || facts.fresh || facts.impostor { 85 } else { 75 };
        let org = self.records.iter().find(|r| r.key.remote_addr == ip).map(|r| r.geo.asn.clone()).unwrap_or_default();
        let dest = if org.is_empty() { ip.clone() } else { format!("{} ({})", ip, org) };
        let mins = ((contact - p.appeared).abs() / 60.0).round() as i64;
        let when = if (contact - p.appeared).abs() < 60.0 { "within a minute of it".to_string() }
                   else if contact >= p.appeared { format!("{} min after", mins) } else { format!("{} min before", mins) };
        let data: String = p.entry.data.chars().take(160).collect();
        let detail = format!("PERSIST+NET: {} was set to start with Windows in {} (\"{}\" = {}) and reached the internet {} ({}) \u{2014} {} [{}]",
            exe, p.entry.loc.label(), p.entry.name, data, when, dest, why.join(", "), p.entry.loc.technique());
        let pid = self.records.iter().find(|r| r.process_path.eq_ignore_ascii_case(&p.target.exe)).map(|r| r.pid).unwrap_or(0);
        self.emit_signal(SecuritySignal::new(now, pid, exe.clone(), Some(ip), SignalKind::PersistNet, severity, detail));
        self.push_toast(format!("\u{26A0} PERSIST+NET: {} starts with Windows and called out", exe), theme::COLOR_FOE, now);
        self.persist_found.retain(|(n, _)| *n != exe);
        self.persist_found.push((exe, p.entry.clone()));
        if self.persist_found.len() > 16 { self.persist_found.remove(0); }
    }

    /// P8: the earliest downloaded program among `family` (pid, name) —
    /// ancestors first — from its Mark of the Web. Hosts only.
    fn download_origin(&self, family: &[(u32, String)], now: f64) -> Option<field_guide::DownloadLine> {
        for (pid, name) in family {
            let path = self.records.iter().find(|r| *pid > 4 && r.pid == *pid && !r.process_path.is_empty())
                .or_else(|| self.records.iter().find(|r| r.process_name.eq_ignore_ascii_case(name) && !r.process_path.is_empty()))
                .map(|r| r.process_path.clone())
                .or_else(|| self.motw_cache.keys().find(|p| identity::exe_name(p).eq_ignore_ascii_case(name)).cloned());
            let Some(path) = path else { continue };
            if let Some((Some(m), created)) = self.motw_cache.get(&path) {
                if m.from_internet() {
                    return Some(field_guide::DownloadLine {
                        file: path.rsplit('\\').next().unwrap_or(&path).to_string(),
                        host: m.host.clone(), referrer: m.referrer_host.clone(),
                        age_secs: created.map(|c| (now - c).max(0.0)),
                    });
                }
            }
        }
        None
    }

    /// An incident's family, ancestors first (P8).
    fn incident_family(inc: &crate::core::correlation::Incident) -> Vec<(u32, String)> {
        inc.ancestors.iter().chain(inc.members.iter()).cloned()
            .chain(std::iter::once((0, inc.process.clone()))).collect()
    }

    // ── New-program probation (P9) ────────────────────────────────

    /// Once a second while windows are open: learn PIDs and children, then
    /// close finished windows into cards (destinations, detections).
    fn tick_probation(&mut self, now: f64) {
        if !self.probation.is_open() || now - self.last_probation_tick < 1.0 { return; }
        self.last_probation_tick = now;
        let recs = &self.records;
        for p in self.probation.open_mut() {
            for r in recs.iter().filter(|r| r.pid > 4 && r.process_path.eq_ignore_ascii_case(&p.path)) { p.pids.insert(r.pid); }
            for r in recs.iter().filter(|r| !r.process_name.eq_ignore_ascii_case(&p.name)
                && r.spawn_chain.iter().any(|a| a.eq_ignore_ascii_case(&p.name))) {
                if p.children.len() < 16 { p.children.insert(r.process_name.clone()); }
            }
        }
        let log = &self.conn_log;
        let records = &self.records;
        let signals = &self.signals;
        let dns_prov = &self.dns_prov;
        let dns_cache = &self.dns_cache;
        let cards = self.probation.close_due(now, |p| {
            let end = p.started + crate::core::probation::WINDOW_SECS;
            let mut add = |ip: &str, port: u16, geo: Option<&crate::core::models::GeoInfo>| {
                if ip.is_empty() || crate::utils::net::is_local_ip(ip) || p.dests.len() >= 64 && !p.dests.contains_key(ip) { return; }
                let d = p.dests.entry(ip.to_string()).or_default();
                d.ports.insert(port);
                if d.host.is_empty() {
                    d.host = dns_prov.host_of(ip).map(str::to_string)
                        .or_else(|| dns_cache.get(ip).filter(|h| !h.is_empty()).cloned()).unwrap_or_default();
                }
                if let Some(g) = geo {
                    if d.org.is_empty() { d.org = g.asn.split_whitespace().skip(1).take(3).collect::<Vec<_>>().join(" "); }
                    if d.kind.is_empty() { d.kind = crate::core::infra::classify(&g.asn).map(|k| k.tag().to_ascii_lowercase()).unwrap_or_default(); }
                    if d.country.is_empty() { d.country = g.country_code.clone(); }
                }
            };
            for e in log.entries().iter().filter(|e| e.process_name.eq_ignore_ascii_case(&p.name) && e.timestamp >= p.started && e.timestamp <= end) {
                add(&e.remote_addr, e.remote_port, e.geo.as_ref());
            }
            for r in records.iter().filter(|r| r.process_path.eq_ignore_ascii_case(&p.path) && !r.inbound && r.first_seen <= end) {
                add(&r.key.remote_addr, r.key.remote_port, Some(&r.geo));
            }
            for s in signals.iter().filter(|s| s.ts >= p.started && s.ts <= end
                && ((s.pid > 4 && p.pids.contains(&s.pid)) || s.process.eq_ignore_ascii_case(&p.name))) {
                if p.detections.len() < 6 {
                    p.detections.push(format!("{} {}", s.kind.tag(), s.detail.chars().skip_while(|c| *c != ':').skip(1).take(90).collect::<String>().trim()));
                }
            }
        });
        if !cards.is_empty() {
            self.probation.save_if_dirty();
            self.ac_cache = None;
        }
    }

    // ── Action Center: timeline, consequence, thaw clock (U2–U4) ──

    /// Everything the open case's detail needs beyond the case itself.
    fn case_extras(&mut self, case: &Case, now: f64) -> (Vec<ac::TimelineEvent>, Option<String>, Option<crate::ui::action_center::FreezeClock>) {
        let alerts: Vec<(f64, u8, String)> = self.alert_events.iter().map(|(ts, tag, m)| (*ts, match tag {
            AlertTag::Foe => 3, AlertTag::Honeypot => 2, AlertTag::Warn | AlertTag::Policy => 1, _ => 0 }, m.clone())).collect();
        let history: Vec<(f64, String)> = self.action_history.recent().map(|r| (r.ts, r.what.clone())).collect();
        let timeline = ac::case_timeline(&case.subject, &alerts, &history);
        // U4: a frozen program's clock.
        let freeze = case.subject.pids.iter().find_map(|p| self.freezer.get(*p))
            .filter(|_| case.source == ac::CaseSource::Frozen)
            .map(|f| crate::ui::action_center::FreezeClock { pid: f.pid, name: f.name.clone(), since: f.since, until: f.until });
        // U3: only what is measurable right now.
        let consequence = if let Some(f) = &freeze {
            Some(match f.until { Some(u) => format!("it thaws by itself at {} and runs again.", crate::core::safety_check::when(u, now)),
                                 None => "it stays paused until you thaw it.".to_string() })
        } else {
            let pids: std::collections::HashSet<u32> = case.subject.pids.iter().copied().filter(|&p| p > 4).collect();
            let rows: Vec<&ConnectionRecord> = self.records.iter().filter(|r| pids.contains(&r.pid) && !r.inbound).collect();
            let tx: u64 = rows.iter().map(|r| r.tx_bytes).sum();
            // Sample the send rate over ≥ 3 s for this case.
            let rate = match self.case_rate.take() {
                Some((id, prev, at, r)) if id == case.id => {
                    if now - at >= 3.0 {
                        let r2 = (tx.saturating_sub(prev)) as f64 / (now - at);
                        self.case_rate = Some((id, tx, now, Some(r2)));
                        Some(r2)
                    } else { self.case_rate = Some((id, prev, at, r)); r }
                }
                _ => { self.case_rate = Some((case.id.clone(), tx, now, None)); None }
            };
            let top = rows.iter().max_by_key(|r| r.tx_bytes).map(|r| {
                self.dns_prov.host_of(&r.key.remote_addr).map(str::to_string)
                    .or_else(|| self.dns_cache.get(&r.key.remote_addr).filter(|h| !h.is_empty()).cloned())
                    .unwrap_or_else(|| r.key.remote_addr.clone())
            });
            let doors: Vec<(u16, &'static str)> = self.listeners.iter().filter(|l| pids.contains(&l.pid))
                .map(|l| (l.local_port, crate::core::exposure::reach_of(&l.local_addr)))
                .filter(|(_, r)| r.open_to_others()).map(|(p, r)| (p, r.label())).collect();
            match (rate, top) {
                (Some(r), Some(dest)) if r >= 1024.0 =>
                    Some(format!("it keeps sending about {}/min to {}.", crate::utils::net::format_bytes(r * 60.0), dest)),
                _ if !doors.is_empty() =>
                    Some(format!("it stays reachable from other machines on TCP {} ({}).", doors[0].0, doors[0].1.to_ascii_lowercase())),
                _ => None,
            }
        };
        (timeline, consequence, freeze)
    }

    /// Apply a finished service snapshot to the table (only when it changed).
    fn drain_services(&mut self, unix_now: f64) {
        if self.services.drain(unix_now) { self.sync_table_services(); }
        if let Some(e) = self.services.error.take() {
            log::warn!("service list unavailable: {}", e);
        }
    }

    fn sync_table_services(&mut self) {
        use crate::ui::connection_table::SvcInfo;
        self.table.services = self.services.map().iter()
            .map(|(&pid, v)| (pid, SvcInfo::from_services(v)))
            .collect();
    }

    fn tick_sparklines(&mut self, now: f64) {
        let _span = crate::utils::perf::span("tick_sparklines"); // TS_PERF=1 only
        const BUCKET_SECS: f64 = 10.0;
        const MAX_BUCKETS: usize = 12;

        if now - self.last_sparkline_tick < BUCKET_SECS { return; }
        self.last_sparkline_tick = now;
        // The basemap's full level / all levels when no longer on screen.
        self.world_map.trim(now);
        // `now` is egui's seconds-since-start (fine for this cadence), but the
        // detectors and proc_timeline hold UNIX timestamps. Passing `now` here
        // made `now - t` hugely negative: nothing was ever pruned (unbounded
        // growth) and lateral-movement alert suppression never reset.
        let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)
            .unwrap_or_default().as_secs_f64();
        self.scan_detector.prune_all(unix_now);
        self.lateral_detector.prune_all(unix_now);
        self.rule_engine.prune_all(unix_now);
        // Bound the other per-IP / per-domain maps that otherwise grow for the
        // whole session on a busy host.
        if let Some(ref mut hp) = self.tracker.honeypot { hp.prune_beacons(unix_now); }
        self.dns_exfil.prune(unix_now);
        self.dns_prov.prune(unix_now);
        self.dga.prune(unix_now);
        self.tick_swap_confirmations(unix_now);
        self.flagged_pids.retain(|_, (_, t)| unix_now - *t < FLAG_SECS);
        // Service labels only for PIDs that still have connections (a reused
        // PID must never inherit another process's services).
        // Listener-only PIDs (RpcSs on 135) count too — EXPOSURE names them.
        let live_pids: std::collections::HashSet<u32> = self.records.iter().map(|r| r.pid)
            .chain(self.listeners.iter().map(|l| l.pid)).collect();
        if self.services.retain_pids(&live_pids) { self.sync_table_services(); }
        // P1: a PID that's gone may be reused by another program.
        let metered: std::collections::HashSet<u32> = self.remote_episodes.keys()
            .flat_map(|t| self.remote_meter.pids(t)).collect();
        self.remote_pids.retain(|pid, _| live_pids.contains(pid) || metered.contains(pid));
        self.remote_meter.prune(unix_now);
        // FREEZE auto-thaw (A1): warn a minute ahead, then thaw on time.
        for f in self.freezer.take_warnings(unix_now) {
            self.push_toast(format!("\u{2744} {} thaws in a minute \u{2014} freeze it again from ACTIONS to keep it paused", f.name),
                theme::COLOR_FROZEN, unix_now);
        }
        for pid in self.freezer.due(unix_now) {
            let (msg, _) = self.thaw_process(pid, "automatically (its time was up)");
            self.alerts.push(format!("\u{2744} {}", msg), AlertTag::Info);
        }
        self.flagged_names.retain(|_, (_, t)| unix_now - *t < FLAG_SECS);
        self.tuning.prune(unix_now);
        self.exfil.prune(unix_now);
        self.staging.prune(unix_now);
        self.dns.trim(50_000);
        self.geo.trim_cache(50_000);
        if self.dns_cache.len() > 20_000 {
            let live: std::collections::HashSet<&str> =
                self.records.iter().map(|r| r.key.remote_addr.as_str()).collect();
            self.dns_cache.retain(|ip, _| live.contains(ip.as_str()));
        }

        // Collect all known process names (from current records)
        let process_names: Vec<String> = self.records.iter()
            .map(|r| r.process_name.clone())
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .collect();

        for name in &process_names {
            let count = self.conn_tick_counts.get(name).copied().unwrap_or(0);
            let history = self.conn_history.entry(name.clone()).or_insert_with(VecDeque::new);
            history.push_back(count);
            if history.len() > MAX_BUCKETS {
                history.pop_front();
            }
        }
        self.conn_tick_counts.clear();

        // Prune stale entries for processes no longer active
        self.conn_history.retain(|name, _| process_names.contains(name));
        self.proc_timeline.retain(|name, (_, last)| {
            process_names.contains(name) || (unix_now - *last) < 3600.0
        });
    }

    fn update_tray_tooltip(&self) {
        if let Some(ref tray) = self.tray_icon {
            let foes = self.records.iter()
                .filter(|r| r.classification == Classification::Foe).count();
            let tip = if foes > 0 {
                format!("ThoughtSlayer \u{26A0} {} FOE connection{}", foes,
                    if foes == 1 { "" } else { "s" })
            } else {
                "ThoughtSlayer \u{2014} Network Sentinel".to_string()
            };
            let _ = tray.set_tooltip(Some(&tip));
        }
    }

    fn build_tray() -> (
        Option<tray_icon::TrayIcon>,
        Option<tray_icon::menu::MenuId>,
        Option<tray_icon::menu::MenuId>,
    ) {
        use tray_icon::{TrayIconBuilder, menu::{Menu, MenuItem, PredefinedMenuItem}};

        // Load icon from the embedded PNG bytes — resize to 64×64 for the notification area
        let icon = (|| -> Option<tray_icon::Icon> {
            let png_bytes = include_bytes!("../assets/icon.png");
            let img = image::load_from_memory_with_format(
                png_bytes, image::ImageFormat::Png).ok()?
                .resize(64, 64, image::imageops::FilterType::Lanczos3)
                .into_rgba8();
            let (w, h) = (img.width(), img.height());
            tray_icon::Icon::from_rgba(img.into_raw(), w, h).ok()
        })();

        let icon = match icon {
            Some(i) => i,
            None => return (None, None, None),
        };

        let show_item = MenuItem::new("Show ThoughtSlayer", true, None);
        let quit_item = MenuItem::new("Quit ThoughtSlayer", true, None);
        let show_id   = show_item.id().clone();
        let quit_id   = quit_item.id().clone();

        let menu = Menu::new();
        let _ = menu.append_items(&[
            &show_item,
            &PredefinedMenuItem::separator(),
            &quit_item,
        ]);

        let tray = TrayIconBuilder::new()
            .with_icon(icon)
            .with_tooltip("ThoughtSlayer — Network Sentinel")
            .with_menu(Box::new(menu))
            .build()
            .ok();

        (tray, Some(quit_id), Some(show_id))
    }

    // ── Log / Map / Graph tabs (restored) ──────────────────
    fn show_log_tab(&mut self, ui: &mut egui::Ui) {
        use crate::ui::grid::{self, DataGrid, GridColumn};

        if self.conn_log.len() == 0 {
            ui.vertical_centered(|ui| {
                ui.add_space(24.0);
                ui.label(egui::RichText::new("CONNECTION LOG EMPTY")
                    .monospace().size(12.0).color(theme::COLOR_TEXT_DIM));
                ui.add_space(4.0);
                ui.label(egui::RichText::new("Closed connections are recorded here as they end.")
                    .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }

        // Action collected from a row context menu (applied after rendering so
        // the log borrow is released first).
        enum LogAction {
            CopyIp(String),
            MarkFriend(String),
            MarkFoe(String),
            MarkUnknown(String),
            Inspect(String, String),
        }
        let mut action: Option<LogAction> = None;

        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(format!("{} logged connection(s)", self.conn_log.len()))
                .monospace().size(theme::FS_SM).color(theme::P_PHOSPHOR));
            ui.label(egui::RichText::new("newest first \u{2014} right-click a row for actions")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if !self.log_search.is_empty()
                    && ui.small_button(egui::RichText::new("\u{00D7}").size(theme::FS_XS)).clicked() {
                    self.log_search.clear();
                }
                ui.add(egui::TextEdit::singleline(&mut self.log_search)
                    .id(egui::Id::new("log_search"))
                    .desired_width(220.0)
                    .hint_text(theme::hint("filter process / ip / state"))
                    .font(egui::FontId::monospace(theme::FS_SM)));
            });
        });
        ui.add_space(2.0);

        // Newest-first view over the ring buffer, optionally filtered. Only
        // indices are materialized; rows are painted straight from the log for
        // the visible window (the old tab cloned + laid out all 10 000).
        let entries = self.conn_log.entries();
        let needle = self.log_search.trim().to_lowercase();
        let view: Vec<usize> = if needle.is_empty() {
            (0..entries.len()).rev().collect()
        } else {
            (0..entries.len()).rev().filter(|&i| {
                let e = &entries[i];
                e.process_name.to_lowercase().contains(&needle)
                    || e.remote_addr.contains(&needle)
                    || e.state.to_lowercase().contains(&needle)
                    || e.classification.to_string().to_lowercase().contains(&needle)
            }).collect()
        };
        if view.is_empty() {
            ui.label(egui::RichText::new("No log entries match the filter.")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            return;
        }

        let cols = [
            GridColumn::new("Time", 84.0, 0.2),
            GridColumn::new("Class", 76.0, 0.0),
            GridColumn::new("Process", 140.0, 1.5),
            GridColumn::new("Remote", 130.0, 1.4),
            GridColumn::new("R.Port", 58.0, 0.0).right(),
            GridColumn::new("L.Port", 58.0, 0.0).right(),
            GridColumn::new("Proto", 52.0, 0.0),
            GridColumn::new("State", 104.0, 0.3),
            GridColumn::new("Duration", 80.0, 0.0).right(),
        ];
        let heights = vec![22.0_f32; view.len()];
        let fs = theme::FS_SM + 0.5;
        let dim = egui::Color32::from_rgb(140, 138, 128);
        DataGrid::new("log_grid_v2", &cols).show(ui, &heights,
            |i| entries[view[i]].entry_id,
            |ui, row| {
                let e = &entries[view[row.idx]];
                let p = ui.painter().clone();
                let cls_col = theme::classification_color(e.classification);
                let accent = match e.classification {
                    Classification::Foe => egui::Color32::from_rgb(220, 70, 70),
                    Classification::Friend => egui::Color32::from_rgb(80, 190, 100),
                    Classification::Unknown => egui::Color32::from_rgb(90, 82, 46),
                };
                let base = if row.idx % 2 == 1 { egui::Color32::from_rgb(12, 12, 9) } else { egui::Color32::from_rgb(7, 7, 5) };
                grid::row_background(&p, row, base, accent, false);
                grid::cell_text(&p, row.cell(0), &fmt_when(e.timestamp), dim, fs, false, false);
                grid::cell_text(&p, row.cell(1), &e.classification.to_string(), cls_col, fs, false, false);
                let pc = if e.process_name.starts_with('<') { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT };
                grid::cell_text(&p, row.cell(2), &e.process_name, pc, fs, false, false);
                let remote = if e.remote_addr.is_empty() { "\u{2014}" } else { e.remote_addr.as_str() };
                grid::cell_text(&p, row.cell(3), remote, theme::COLOR_TEXT, fs, false, false);
                let rp = if e.remote_port == 0 { "\u{2014}".to_string() } else { e.remote_port.to_string() };
                grid::cell_text(&p, row.cell(4), &rp, dim, fs, true, false);
                grid::cell_text(&p, row.cell(5), &e.local_port.to_string(), dim, fs, true, false);
                grid::cell_text(&p, row.cell(6), &e.protocol, dim, fs, false, false);
                let sc = if e.still_active { theme::state_color(&e.state) } else { theme::COLOR_TEXT_DIM };
                let st = if e.still_active { e.state.clone() } else { format!("{} \u{2192} closed", e.state) };
                grid::cell_text(&p, row.cell(7), &st, sc, fs, false, false);
                let dur = if e.still_active { "live".to_string() } else { crate::utils::net::format_duration(e.duration) };
                grid::cell_text(&p, row.cell(8), &dur, if e.still_active { theme::P_PHOSPHOR } else { dim }, fs, true, false);

                let has_ip = !e.remote_addr.is_empty();
                row.resp.context_menu(|ui| {
                    ui.label(egui::RichText::new(if has_ip { e.remote_addr.as_str() } else { e.process_name.as_str() })
                        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    ui.separator();
                    let ip = e.remote_addr.clone();
                    if ui.add_enabled(has_ip, egui::Button::new("Copy IP")).clicked() {
                        action = Some(LogAction::CopyIp(ip.clone())); ui.close_menu();
                    }
                    if ui.add_enabled(has_ip, egui::Button::new("Inspect")).clicked() {
                        action = Some(LogAction::Inspect(ip.clone(), e.process_name.clone())); ui.close_menu();
                    }
                    ui.separator();
                    if ui.add_enabled(has_ip, egui::Button::new("Mark FRIEND")).clicked() {
                        action = Some(LogAction::MarkFriend(ip.clone())); ui.close_menu();
                    }
                    if ui.add_enabled(has_ip, egui::Button::new("Mark FOE")).clicked() {
                        action = Some(LogAction::MarkFoe(ip.clone())); ui.close_menu();
                    }
                    if ui.add_enabled(has_ip, egui::Button::new("Mark UNKNOWN")).clicked() {
                        action = Some(LogAction::MarkUnknown(ip.clone())); ui.close_menu();
                    }
                });
            });

        if let Some(action) = action {
            match action {
                LogAction::CopyIp(ip)       => { ui.ctx().copy_text(ip); }
                LogAction::Inspect(ip, p)   => { self.open_inspect(ip, p, None); }
                LogAction::MarkFriend(ip)   => {
                    self.tracker.mark_friend(&ip);
                    self.reclassify_ip(&ip, Classification::Friend);
                    self.alerts.push(format!("Marked {} as FRIEND", ip), AlertTag::Friend);
                    sound::play_friend_chime();
                }
                LogAction::MarkFoe(ip)      => {
                    self.tracker.mark_foe(&ip);
                    self.reclassify_ip(&ip, Classification::Foe);
                    self.alerts.push(format!("Marked {} as FOE", ip), AlertTag::Foe);
                    sound::play_foe_alert();
                }
                LogAction::MarkUnknown(ip)  => {
                    self.tracker.mark_unknown(&ip);
                    self.reclassify_ip(&ip, Classification::Unknown);
                    self.alerts.push(format!("Marked {} as UNKNOWN", ip), AlertTag::Info);
                }
            }
        }
    }

    // ── GeoJSON vector overlay (F2) ────────────────────────────────

    /// Kick off a one-shot background parse of the 50m coastline + national
    /// borders GeoJSON (Natural Earth, `data/ne_cache/`) for the world map's
    /// vector overlay. Idempotent: no-op once loaded or a parse is in flight.
    /// Pure local file I/O — no network, so the air-gapped default is preserved.
    fn start_geojson_load(&mut self) {
        if self.geo_lines.is_some() || self.geo_lines_rx.is_some() { return; }
        let dir = self.data_dir.join("ne_cache");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out: Vec<Vec<[f32; 2]>> = Vec::new();
            parse_geojson_lines(&dir.join("coastline_50m.geojson"), &mut out);
            parse_geojson_lines(&dir.join("borders_50m.geojson"), &mut out);
            let _ = tx.send(rings_with_bbox(out));
        });
        self.geo_lines_rx = Some(rx);
    }

    /// Lazily parse the high-detail 10m coastline (a ~10 MB file) the first time
    /// the user zooms in far enough to benefit from it. Same idempotent pattern.
    fn start_geojson_load_10m(&mut self) {
        if self.geo_lines10.is_some() || self.geo_lines10_rx.is_some() { return; }
        let dir = self.data_dir.join("ne_cache");
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut out: Vec<Vec<[f32; 2]>> = Vec::new();
            parse_geojson_lines(&dir.join("coastline_10m.geojson"), &mut out);
            let _ = tx.send(rings_with_bbox(out));
        });
        self.geo_lines10_rx = Some(rx);
    }

    /// Drain completed GeoJSON parses into the render caches (called each frame
    /// the map is visible).
    fn poll_geojson(&mut self) {
        if let Some(rx) = &self.geo_lines_rx {
            if let Ok(lines) = rx.try_recv() {
                self.geo_lines = Some(lines);
                self.geo_lines_rx = None;
            }
        }
        if let Some(rx) = &self.geo_lines10_rx {
            if let Ok(lines) = rx.try_recv() {
                self.geo_lines10 = Some(lines);
                self.geo_lines10_rx = None;
            }
        }
    }

    /// Rebuild the map's endpoint snapshot at most twice a second: live remote
    /// peers from `records` (aggregated per IP, current classification) plus up
    /// to 300 recently-logged IPs that are no longer connected ("recent").
    fn refresh_map_nodes(&mut self, now: f64) {
        if now - self.map_nodes_at < 0.5 && self.map_nodes_at > 0.0 { return; }
        self.map_nodes_at = now;

        let focus = self.map_focus.clone();
        let is_focus = |name: &str| focus.as_deref().map_or(false, |f| name.eq_ignore_ascii_case(f));
        let mut by_ip: HashMap<String, usize> = HashMap::new();
        let mut nodes: Vec<MapNode> = Vec::new();
        let mut bytes: HashMap<String, (u64, u64)> = HashMap::new();
        let mut fbytes: HashMap<String, (u64, u64)> = HashMap::new();
        for r in &self.records {
            if r.key.remote_addr.is_empty() || r.key.protocol == "UDP" { continue; }
            if r.geo.latitude == 0.0 && r.geo.longitude == 0.0 { continue; }
            let live = !matches!(r.state.as_str(), "CLOSED" | "TIME_WAIT");
            let routine = r.classification == Classification::Unknown && r.evidence.routine;
            let mine = is_focus(&r.process_name);
            let b = bytes.entry(r.key.remote_addr.clone()).or_insert((0, 0));
            b.0 += r.tx_bytes;
            b.1 += r.rx_bytes;
            if mine {
                let b = fbytes.entry(r.key.remote_addr.clone()).or_insert((0, 0));
                b.0 += r.tx_bytes;
                b.1 += r.rx_bytes;
            }
            match by_ip.get(&r.key.remote_addr) {
                Some(&i) => {
                    let n = &mut nodes[i];
                    n.conns += 1;
                    n.live |= live;
                    if live { n.routine &= routine; }
                    if map_cls_rank(r.classification) > map_cls_rank(n.cls) { n.cls = r.classification; }
                    n.inbound |= live && r.inbound;
                    n.focused |= mine;
                    if mine && live { n.focus_conns += 1; }
                }
                None => {
                    by_ip.insert(r.key.remote_addr.clone(), nodes.len());
                    nodes.push(MapNode {
                        lat: r.geo.latitude as f32, lon: r.geo.longitude as f32,
                        cls: r.classification, ip: r.key.remote_addr.clone(),
                        process: r.process_name.clone(), org: r.geo.asn.clone(),
                        country: r.geo.display(), live, conns: 1,
                        approx: r.geo.city.is_empty(), accuracy_km: r.geo.accuracy_km, routine: routine || !live,
                        up_bps: 0.0, down_bps: 0.0,
                        inbound: live && r.inbound,
                        focused: mine, focus_conns: usize::from(mine && live), focus_bps: 0.0,
                    });
                }
            }
        }
        // Bytes/s per address over steady 2 s windows — and the focused
        // program's own share (U7).
        if self.map_rates.due(now) { self.map_rates.update(now, bytes); }
        if self.map_focus_rates.due(now) { self.map_focus_rates.update(now, fbytes); }
        for n in nodes.iter_mut() {
            (n.up_bps, n.down_bps) = self.map_rates.get(&n.ip);
            let (u, d) = self.map_focus_rates.get(&n.ip);
            n.focus_bps = u + d;
        }

        // Recently logged peers that are not currently connected.
        let recent: Vec<(String, Classification, String)> = {
            let mut seen = std::collections::HashSet::<&str>::new();
            let mut out = Vec::new();
            for e in self.conn_log.entries().iter().rev() {
                if seen.len() >= 300 { break; }
                if e.remote_addr.is_empty() || !seen.insert(e.remote_addr.as_str()) { continue; }
                if !by_ip.contains_key(&e.remote_addr) {
                    out.push((e.remote_addr.clone(), e.classification, e.process_name.clone()));
                }
            }
            out
        };
        for (ip, cls, process) in recent {
            let geo = self.geo.lookup(&ip);
            if geo.latitude == 0.0 && geo.longitude == 0.0 { continue; }
            let focused = is_focus(&process);
            nodes.push(MapNode {
                lat: geo.latitude as f32, lon: geo.longitude as f32, cls, ip, process,
                org: geo.asn.clone(), country: geo.display(), live: false, conns: 0,
                approx: geo.city.is_empty(), accuracy_km: geo.accuracy_km, routine: false, up_bps: 0.0, down_bps: 0.0,
                inbound: false, focused, focus_conns: 0, focus_bps: 0.0,
            });
        }
        self.map_nodes = nodes;
    }

    /// U7: show one program on the map (or everything again). Takes effect on
    /// the next frame; the focused rates start fresh.
    fn set_map_focus(&mut self, focus: Option<String>) {
        let focus = focus.map(|f| f.trim().to_string()).filter(|f| !f.is_empty());
        if focus == self.map_focus { return; }
        self.map_focus = focus;
        self.map_focus_rates.clear();
        self.map_nodes_at = 0.0;
    }

    /// U6: rebuild the 24-hour trail list from the connection log — at most
    /// once a minute, and only when the log moved. Locations come from the
    /// local GeoIP database; "new today" from NEW TODAY's own notes.
    fn refresh_map_trails(&mut self, now: f64) {
        use crate::ui::ghost_trails as gt;
        let mark = (self.conn_log.entries().len(), self.conn_log.entries().back().map_or(0, |e| e.entry_id));
        if !self.map_trails.needs_data(now, mark) { return; }
        let today: std::collections::HashSet<&str> = self.firsts.today(now).into_iter()
            .filter(|f| matches!(f.kind, FirstKind::Destination | FirstKind::Program))
            .map(|f| f.key.as_str())
            .collect();
        let mut place: HashMap<&str, (f32, f32, String)> = HashMap::new();
        let mut rows: Vec<(f64, String, f32, f32, bool)> = Vec::new();
        for e in self.conn_log.entries().iter().rev() {
            if now - e.timestamp > gt::WINDOW_SECS { break; }
            if e.remote_addr.is_empty() || e.protocol == "UDP" { continue; }
            // The same lookup the live and recent markers use (a location saved
            // in the log may come from an older database).
            let (lat, lon, asn) = place.entry(e.remote_addr.as_str()).or_insert_with(|| {
                let g = self.geo.lookup(&e.remote_addr);
                (g.latitude as f32, g.longitude as f32, g.asn)
            }).clone();
            let p = e.process_name.to_ascii_lowercase();
            let fresh = today.contains(format!("prog|{}", p).as_str())
                || today.contains(format!("dest|{}|{}", p, asn).as_str());
            rows.push((e.timestamp, p, lat, lon, fresh));
        }
        let ghosts = gt::collect(rows.iter().map(|(t, p, la, lo, f)| (*t, p.as_str(), *la, *lo, *f)), now);
        self.map_trails.set_data(ghosts, now, mark);
    }

    fn show_map_tab(&mut self, ui: &mut egui::Ui) {
        let _span = crate::utils::perf::span("show_map_tab"); // TS_PERF=1 only
        // Load / drain the Natural-Earth vector overlay (F2) + basemap lazily.
        self.start_geojson_load();
        self.poll_geojson();
        self.world_map.ensure_loaded(ui.ctx());

        let unix_now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        self.refresh_map_nodes(unix_now);
        // U5: the open doors (cached per records generation). U6: the trail
        // list (≤ 1/min) — and its texture freed while the layer is off.
        let doors = if self.map_show_exposure { Some(self.exposure_doors().0) } else { None };
        if self.map_show_trails { self.refresh_map_trails(unix_now); } else { self.map_trails.release(); }
        // U7: one program in focus dims everything else.
        let focus = self.map_focus.clone();
        let focusing = focus.is_some();

        let now_t = ui.ctx().input(|i| i.time) as f32;
        // Frames only while something on the map moves (G8 "Idle test"):
        // packets and pulses follow real bytes; a still map costs nothing.
        let mut animating = false;

        let full_view = self.view == MainView::Map;
        let (view, resp) = ui.allocate_exact_size(ui.available_size(), egui::Sense::click_and_drag());
        if view.width() < 40.0 || view.height() < 40.0 { return; }

        // ── Projection: equirectangular, "cover" fit ──────────────
        // zoom 1.0 = the world exactly covers the viewport (no letterbox —
        // the old 2:1 "contain" box left most of a short, wide panel empty and
        // a restored pixel pan could park the map in a corner). The view is
        // anchored by its CENTER in lon/lat, so it survives panel resizes.
        let cover_w = view.width().max(view.height() * 2.0);
        let min_zoom = (view.width().min(view.height() * 2.0) / cover_w).clamp(0.05, 1.0);
        const MAX_ZOOM: f32 = 24.0;
        if self.map_needs_home_center {
            self.map_center = egui::vec2(self.home_lon, self.home_lat);
            self.map_zoom = 1.0;
            self.map_needs_home_center = false;
        }
        self.map_zoom = self.map_zoom.clamp(min_zoom, MAX_ZOOM);

        // Keep the lon/lat under `ptr` fixed while zooming by `factor`.
        let zoom_at = |center: &mut egui::Vec2, zoom: &mut f32, ptr: egui::Pos2, factor: f32| {
            let w0 = cover_w * *zoom;
            let lon = center.x + (ptr.x - view.center().x) / w0 * 360.0;
            let lat = center.y - (ptr.y - view.center().y) / (w0 * 0.5) * 180.0;
            *zoom = (*zoom * factor).clamp(min_zoom, MAX_ZOOM);
            let w1 = cover_w * *zoom;
            center.x = lon - (ptr.x - view.center().x) / w1 * 360.0;
            center.y = lat + (ptr.y - view.center().y) / (w1 * 0.5) * 180.0;
        };
        // Layer-aware: scrolling over a window / menu / toast floating above the
        // map (e.g. the inspect window, which now opens right next to a cluster)
        // must not zoom the map underneath.
        let hover_ptr = ui.ctx().input(|i| i.pointer.hover_pos())
            .filter(|_| ui.rect_contains_pointer(view));
        let scroll = ui.ctx().input(|i| i.smooth_scroll_delta.y);
        if let Some(ptr) = hover_ptr {
            if scroll != 0.0 {
                // Proportional to the (smoothed) wheel delta: ~1.16× per notch.
                zoom_at(&mut self.map_center, &mut self.map_zoom, ptr, (scroll * 0.003).exp());
            }
        }
        if resp.dragged() {
            let d = resp.drag_delta();
            let w = cover_w * self.map_zoom;
            self.map_center.x -= d.x / w * 360.0;
            self.map_center.y += d.y / (w * 0.5) * 180.0;
        }
        if resp.double_clicked() {
            if let Some(p) = resp.interact_pointer_pos() {
                zoom_at(&mut self.map_center, &mut self.map_zoom, p, 2.0);
            }
        }
        // Clamp so the world always covers the viewport where it can.
        let world_w = cover_w * self.map_zoom;
        let world_h = world_w * 0.5;
        {
            let hx = view.width() * 0.5 / world_w * 360.0;
            let hy = view.height() * 0.5 / world_h * 180.0;
            self.map_center.x = if hx >= 180.0 { 0.0 } else { self.map_center.x.clamp(-180.0 + hx, 180.0 - hx) };
            self.map_center.y = if hy >= 90.0 { 0.0 } else { self.map_center.y.clamp(-90.0 + hy, 90.0 - hy) };
        }
        if self.map_zoom >= 3.0 { self.start_geojson_load_10m(); }

        let (lon0, lat0) = (self.map_center.x, self.map_center.y);
        let (vcx, vcy) = (view.center().x, view.center().y);
        let ll = |lat: f32, lon: f32| egui::pos2(
            vcx + (lon - lon0) / 360.0 * world_w,
            vcy - (lat - lat0) / 180.0 * world_h,
        );
        // Visible lon/lat window (+ a small margin) for culling.
        let vis_lon = (lon0 - view.width() * 0.5 / world_w * 360.0 - 2.0,
                       lon0 + view.width() * 0.5 / world_w * 360.0 + 2.0);
        let vis_lat = (lat0 - view.height() * 0.5 / world_h * 180.0 - 2.0,
                       lat0 + view.height() * 0.5 / world_h * 180.0 + 2.0);
        let full_rect = egui::Rect::from_min_max(ll(90.0, -180.0), ll(-90.0, 180.0));
        let painter = ui.painter_at(view);

        // ── 1. Background + basemap ───────────────────────────────
        painter.rect_filled(view, 0.0, egui::Color32::from_rgb(1, 2, 5));
        painter.rect_filled(full_rect.intersect(view), 0.0, egui::Color32::from_rgb(2, 5, 11));
        self.world_map.render(&painter, full_rect, egui::Color32::from_gray(215));

        // ── 2. Graticule (15°) ────────────────────────────────────
        {
            let gc = egui::Color32::from_rgba_unmultiplied(40, 70, 105, 34);
            let stroke = egui::Stroke::new(0.6_f32, gc);
            let mut la = -75;
            while la <= 75 {
                let lat = la as f32;
                if lat >= vis_lat.0 && lat <= vis_lat.1 {
                    painter.line_segment([ll(lat, vis_lon.0.max(-180.0)), ll(lat, vis_lon.1.min(180.0))], stroke);
                }
                la += 15;
            }
            let mut lo = -165;
            while lo <= 180 {
                let lon = lo as f32;
                if lon >= vis_lon.0 && lon <= vis_lon.1 {
                    painter.line_segment([ll(vis_lat.1.min(85.0), lon), ll(vis_lat.0.max(-85.0), lon)], stroke);
                }
                lo += 15;
            }
            // The equator a touch brighter as an orientation cue.
            if 0.0 >= vis_lat.0 && 0.0 <= vis_lat.1 {
                painter.line_segment([ll(0.0, vis_lon.0.max(-180.0)), ll(0.0, vis_lon.1.min(180.0))],
                    egui::Stroke::new(0.8_f32, egui::Color32::from_rgba_unmultiplied(60, 100, 140, 50)));
            }
        }

        // ── 3. Coastlines + borders (Natural Earth), culled + decimated ─
        // Rings whose precomputed lon/lat bbox misses the viewport are skipped
        // before any projection, and consecutive points closer than ~0.9px are
        // dropped — at zoom 1 that removes most of the 50m data's vertices.
        let draw_rings = |rings: &[GeoRing], stroke: egui::Stroke| {
            for ring in rings {
                let [mnx, mny, mxx, mxy] = ring.bbox;
                if mxx < vis_lon.0 || mnx > vis_lon.1 || mxy < vis_lat.0 || mny > vis_lat.1 { continue; }
                let mut pts: Vec<egui::Pos2> = Vec::with_capacity(ring.pts.len().min(512));
                for p in &ring.pts {
                    let q = ll(p[1], p[0]);
                    match pts.last() {
                        Some(l) if (q.x - l.x).abs() + (q.y - l.y).abs() < 0.9 => {}
                        _ => pts.push(q),
                    }
                }
                if let (Some(&first_pt), Some(last)) = (ring.pts.last(), pts.last()) {
                    let q = ll(first_pt[1], first_pt[0]);
                    if *last != q { pts.push(q); }
                }
                if pts.len() >= 2 { painter.add(egui::Shape::line(pts, stroke)); }
            }
        };
        let land_s = egui::Stroke::new(0.9_f32, egui::Color32::from_rgba_unmultiplied(70, 150, 105, 120));
        match &self.geo_lines {
            Some(rings) => {
                if self.map_zoom >= 3.0 {
                    if let Some(fine) = &self.geo_lines10 {
                        draw_rings(fine, egui::Stroke::new(0.7_f32, egui::Color32::from_rgba_unmultiplied(70, 150, 105, 110)));
                    }
                }
                draw_rings(rings, land_s);
            }
            None => {
                // Baked-in simplified outlines while the Natural-Earth parse runs
                // (or if data/ne_cache is absent).
                for cont in MAP_FALLBACK_OUTLINES {
                    let pts: Vec<egui::Pos2> = cont.iter().map(|&(la, lo)| ll(la, lo)).collect();
                    painter.add(egui::Shape::line(pts, land_s));
                }
            }
        }

        // ── 3b. 24-hour ghost trails (U6): one cached texture ─────
        if self.map_show_trails {
            let key = crate::ui::ghost_trails::ViewKey {
                geo: [lon0 - view.width() * 0.5 / world_w * 360.0, lat0 + view.height() * 0.5 / world_h * 180.0,
                      lon0 + view.width() * 0.5 / world_w * 360.0, lat0 - view.height() * 0.5 / world_h * 180.0],
                size: [view.width(), view.height()],
                ppp: ui.ctx().pixels_per_point(),
                home: [self.home_lon, self.home_lat],
            };
            self.map_trails.paint(ui.ctx(), &painter, view, key, &ll, focus.as_deref(), unix_now);
        }

        // ── 4. Cluster endpoints in screen space ──────────────────
        let home = ll(self.home_lat, self.home_lon);
        let show_recent = self.map_show_recent;
        struct Cluster { sum: egui::Vec2, members: Vec<usize>, cls: Classification, live: usize, conns: usize,
                         routine: bool, up: f32, down: f32,
                         // U5: live inbound members. U7: the focused program's members, conns, bytes/s.
                         inbound: usize, focused: usize, f_conns: usize, f_bps: f32 }
        let mut clusters: Vec<Cluster> = Vec::new();
        {
            const CELL: f32 = 18.0;
            let mut cell_of: HashMap<(i32, i32), usize> = HashMap::new();
            for (i, n) in self.map_nodes.iter().enumerate() {
                if !n.live && !show_recent { continue; }
                let p = ll(n.lat, n.lon);
                if !view.expand(40.0).contains(p) { continue; }
                let key = ((p.x / CELL).floor() as i32, (p.y / CELL).floor() as i32);
                let ci = *cell_of.entry(key).or_insert_with(|| {
                    clusters.push(Cluster { sum: egui::Vec2::ZERO, members: Vec::new(),
                        cls: Classification::Friend, live: 0, conns: 0, routine: true, up: 0.0, down: 0.0,
                        inbound: 0, focused: 0, f_conns: 0, f_bps: 0.0 });
                    clusters.len() - 1
                });
                let c = &mut clusters[ci];
                c.sum += p.to_vec2();
                if c.members.is_empty() || map_cls_rank(n.cls) > map_cls_rank(c.cls) { c.cls = n.cls; }
                c.members.push(i);
                if n.live { c.live += 1; c.routine &= n.routine; }
                c.conns += n.conns;
                c.up += n.up_bps;
                c.down += n.down_bps;
                if n.live && n.inbound { c.inbound += 1; }
                if n.focused {
                    c.focused += 1;
                    c.f_conns += n.focus_conns;
                    c.f_bps += n.focus_bps;
                }
            }
        }
        let center_of = |c: &Cluster| (c.sum / c.members.len() as f32).to_pos2();
        let col_of = |cls: Classification| match cls {
            Classification::Foe     => egui::Color32::from_rgb(235, 72, 72),
            Classification::Friend  => egui::Color32::from_rgb(70, 212, 110),
            Classification::Unknown => egui::Color32::from_rgb(214, 178, 84),
        };
        let with_a = |c: egui::Color32, a: u8| egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a);
        // U7: how much of a cluster shows while a program is in focus.
        const DIM: f32 = 0.22;
        let keep = |c: &Cluster| if focusing && c.focused == 0 { DIM } else { 1.0 };
        let fade = |a: u8, k: f32| (a as f32 * k) as u8;

        // ── 5. Proximity mesh between nearby clusters ─────────────
        if self.map_show_mesh {
            let mesh_k = if focusing { DIM } else { 1.0 };
            let n_mesh = clusters.len().min(120);
            for i in 0..n_mesh {
                let pi = center_of(&clusters[i]);
                for j in (i + 1)..n_mesh {
                    let pj = center_of(&clusters[j]);
                    let d2 = (pi - pj).length_sq();
                    if d2 < 90.0 * 90.0 {
                        let a = fade(((1.0 - d2.sqrt() / 90.0) * 40.0) as u8, mesh_k);
                        painter.line_segment([pi, pj],
                            egui::Stroke::new(0.6_f32, egui::Color32::from_rgba_unmultiplied(70, 130, 95, a)));
                    }
                }
            }
        }

        // ── 6. Arcs HOME → cluster (one polyline per layer) ───────
        let etw_on = self.etw.is_available();
        let show_arcs = self.map_show_arcs;
        for c in clusters.iter() {
            // U7: the focused program's arcs show even with ARCS off.
            let focused = focusing && c.focused > 0;
            if !show_arcs && !focused { continue; }
            let k = keep(c);
            let target = center_of(c);
            let d = target - home;
            let len = d.length();
            if len < 6.0 { continue; }
            let live = c.live > 0;
            // ROUTINE arcs recede; the unexplained ones carry the eye (G8).
            let routine = live && c.routine && c.cls == Classification::Unknown;
            let col = if routine { theme::COLOR_ROUTINE } else { col_of(c.cls) };
            // Bend proportional to length: the same shape at every zoom.
            let cp = crate::ui::ghost_trails::arc_control([home.x, home.y], [target.x, target.y]);
            let cp = egui::pos2(cp[0], cp[1]);
            let bez = |t: f32| -> egui::Pos2 {
                let mt = 1.0 - t;
                egui::pos2(mt * mt * home.x + 2.0 * mt * t * cp.x + t * t * target.x,
                           mt * mt * home.y + 2.0 * mt * t * cp.y + t * t * target.y)
            };
            let pts: Vec<egui::Pos2> = (0..=28).map(|i| bez(i as f32 / 28.0)).collect();
            if live {
                // Focused: thickness follows the program's own bytes/s here
                // (log scale — 1 KB/s ≈ 4 px, 1 MB/s ≈ 7 px); without ETW its
                // connection count.
                let w = if focused {
                    if etw_on { 1.2 + (c.f_bps.max(0.0) + 1.0).log10().min(7.0) * 0.9 }
                    else { 1.2 + (c.f_conns as f32).ln_1p() * 0.8 }
                } else {
                    1.1 + (c.conns as f32).ln_1p() * 0.35
                };
                let (glow_a, line_a) = if routine { (8, 95) } else { (16, 165) };
                painter.add(egui::Shape::line(pts.clone(), egui::Stroke::new(w + 3.5, with_a(col, fade(glow_a, k)))));
                painter.add(egui::Shape::line(pts, egui::Stroke::new(w, with_a(col, fade(line_a, k)))));
                // Motion = traffic (G8): packet count and speed follow the
                // flow's bytes/s, direction its dominant side; an idle flow
                // carries none. Without ETW activity is unknown: one slow packet.
                // Dimmed arcs carry none.
                let bps = etw_on.then_some(if focused { c.f_bps } else { c.up + c.down });
                let (packets, speed) = if k < 1.0 { (0, 0.0) } else { map_flow_packets(bps) };
                let inbound = c.down > c.up;
                let seed = (graph_hash(&self.map_nodes[c.members[0]].ip) % 1000) as f32 / 1000.0;
                if packets > 0 { animating = true; }
                for k in 0..packets {
                    let phase = (now_t * speed + seed + k as f32 / packets as f32).fract();
                    let pp = bez(if inbound { 1.0 - phase } else { phase });
                    let bright = egui::Color32::from_rgb(
                        col.r().saturating_add(25), col.g().saturating_add(25), col.b().saturating_add(25));
                    painter.circle_filled(pp, 3.2, with_a(col, if routine { 35 } else { 60 }));
                    painter.circle_filled(pp, 1.6, bright);
                }
            } else if show_recent {
                painter.add(egui::Shape::line(pts, egui::Stroke::new(if focused { 1.2_f32 } else { 0.7 },
                    with_a(col, fade(if focused { 90 } else { 40 }, k)))));
            }
        }

        // ── 6b. Inbound arcs INTO home (U5) ───────────────────────
        // Bent to the other side of the outgoing arc, with a chevron at home:
        // someone else opened this conversation.
        let mut inbound_drawn = 0usize;
        if doors.is_some() {
            for c in clusters.iter().filter(|c| c.inbound > 0) {
                let from = center_of(c);
                let d = home - from;
                let len = d.length();
                if len < 6.0 { continue; }
                inbound_drawn += c.inbound;
                let k = keep(c);
                let cp = crate::ui::ghost_trails::arc_control([from.x, from.y], [home.x, home.y]);
                let cp = egui::pos2(cp[0], cp[1]);
                let bez = |t: f32| -> egui::Pos2 {
                    let mt = 1.0 - t;
                    egui::pos2(mt * mt * from.x + 2.0 * mt * t * cp.x + t * t * home.x,
                               mt * mt * from.y + 2.0 * mt * t * cp.y + t * t * home.y)
                };
                let pts: Vec<egui::Pos2> = (0..=28).map(|i| bez(i as f32 / 28.0)).collect();
                let w = 1.3 + (c.inbound as f32).ln_1p() * 0.5;
                painter.add(egui::Shape::line(pts.clone(), egui::Stroke::new(w + 3.0, with_a(theme::COLOR_INBOUND, fade(18, k)))));
                painter.add(egui::Shape::line(pts, egui::Stroke::new(w, with_a(theme::COLOR_INBOUND, fade(190, k)))));
                // Chevron just outside HOME's ring, pointing in.
                let tip = bez(1.0 - (18.0 / len).min(0.5));
                let back = bez(1.0 - (26.0 / len).min(0.6));
                let dir = (tip - back).normalized();
                let side = egui::vec2(-dir.y, dir.x) * 3.6;
                painter.add(egui::Shape::convex_polygon(vec![tip, back + side, back - side],
                    with_a(theme::COLOR_INBOUND, fade(230, k)), egui::Stroke::NONE));
            }
        }

        // ── 7. Markers (+ hover / click / right-click) ───────────
        let mut map_inspect:   Option<(String, String, egui::Pos2)> = None;
        let mut map_menu_open: Option<MapMenuState> = None;
        let preview_pick = if self.preview_map_menu {
            clusters.iter().enumerate()
                .filter(|(_, c)| view.contains(center_of(c)))
                .max_by_key(|(_, c)| (c.conns, c.members.len()))
                .map(|(i, _)| i)
        } else { None };
        let mut zoom_to:       Option<egui::Pos2> = None;
        for (ci, c) in clusters.iter().enumerate() {
            let pos = center_of(c);
            // ROUTINE markers sit still in the quiet tint; only what isn't
            // explained pulses for attention (G8: motion that means something).
            let routine = c.live > 0 && c.routine && c.cls == Classification::Unknown;
            let col = if routine { theme::COLOR_ROUTINE } else { col_of(c.cls) };
            let k = keep(c);
            let n = c.members.len();
            let r = (3.2 + (n as f32).ln() * 2.4).min(12.0);
            if c.live > 0 {
                if !routine && k >= 1.0 {
                    // Unexplained: it pulses while bytes flow to it, and holds a
                    // steady halo while idle — attention without a frame loop.
                    if etw_on && c.up + c.down >= 1.0 {
                        let phase = (now_t * 1.4 + ci as f32 * 0.37) % std::f32::consts::TAU;
                        let pulse = phase.sin() * 0.5 + 0.5;
                        painter.circle_filled(pos, r + 2.0 + pulse * 6.0, with_a(col, (46.0 * (1.0 - pulse)) as u8));
                        animating = true;
                    } else {
                        painter.circle_stroke(pos, r + 4.0, egui::Stroke::new(1.0_f32, with_a(col, 60)));
                    }
                }
                painter.circle_filled(pos, r, with_a(col, fade(235, k)));
                painter.circle_stroke(pos, r, egui::Stroke::new(1.0_f32, egui::Color32::from_rgba_unmultiplied(0, 0, 0, fade(150, k))));
            } else {
                painter.circle_filled(pos, r, with_a(col, fade(45, k)));
                painter.circle_stroke(pos, r, egui::Stroke::new(1.0_f32, with_a(col, fade(150, k))));
            }
            if n > 1 && k >= 1.0 {
                let txt = n.to_string();
                if r >= 7.0 {
                    painter.text(pos, egui::Align2::CENTER_CENTER, txt,
                        egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(12, 12, 10));
                } else {
                    painter.text(pos + egui::vec2(r + 2.0, -r - 1.0), egui::Align2::LEFT_BOTTOM, txt,
                        egui::FontId::monospace(theme::FS_XS), col);
                }
            }

            if !view.contains(pos) { continue; }
            let primary = &self.map_nodes[c.members[0]];
            let hit = egui::Rect::from_center_size(pos, egui::vec2(r * 2.0 + 10.0, r * 2.0 + 10.0));
            let cresp = ui.interact(hit, egui::Id::new(("map_cl", &primary.ip)), egui::Sense::click());
            if cresp.hovered() {
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            let cresp = cresp.on_hover_ui(|ui| {
                ui.set_max_width(360.0);
                if n == 1 {
                    let nd = primary;
                    ui.label(egui::RichText::new(&nd.ip).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    if let Some(h) = self.dns_cache.get(&nd.ip).filter(|h| !h.is_empty()) {
                        ui.label(egui::RichText::new(h).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT));
                    }
                    let proc_s = if nd.process.is_empty() { "<unknown>" } else { nd.process.as_str() };
                    ui.label(egui::RichText::new(proc_s).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT));
                    ui.label(egui::RichText::new(format!("{}  \u{2022}  {}",
                        if nd.country.is_empty() { "\u{2014}" } else { nd.country.as_str() },
                        if nd.org.is_empty() { "no ASN" } else { nd.org.as_str() }))
                        .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    let st = if nd.live { format!("\u{25CF} LIVE \u{2014} {} connection(s)", nd.conns) } else { "\u{25CB} recent (closed)".to_string() };
                    ui.label(egui::RichText::new(st).monospace().size(theme::FS_XS).color(col));
                    if nd.conns > 1 {
                        ui.label(egui::RichText::new("right-click to list every connection")
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    }
                    // How sure GeoIP is about this point — its own accuracy radius,
                    // when the database publishes one (DB-IP's free edition doesn't).
                    if nd.approx {
                        let within = if nd.accuracy_km > 0 { format!(" (within ~{} km)", nd.accuracy_km) } else { String::new() };
                        ui.label(egui::RichText::new(format!(
                            "\u{2248} approximate: GeoIP has no city for it{} \u{2014} not the host's real location", within))
                            .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(200, 160, 90)));
                    } else if nd.accuracy_km > 0 {
                        ui.label(egui::RichText::new(format!("GeoIP places it within ~{} km of this point", nd.accuracy_km))
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    } else {
                        ui.label(egui::RichText::new("GeoIP names this city but not how sure it is \u{2014} read it as roughly here")
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    }
                    if crate::core::infra::many_places(&nd.ip, &nd.org) {
                        ui.label(egui::RichText::new(
                            "\u{2248} CDN / anycast: usually served from many cities at once \u{2014} GeoIP shows one place for all of them")
                            .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(200, 160, 90)));
                    }
                } else {
                    ui.label(egui::RichText::new(format!("{} endpoints \u{2022} {} live", n, c.live))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    let approx: Vec<&MapNode> = c.members.iter().map(|&mi| &self.map_nodes[mi]).filter(|nd| nd.approx).collect();
                    if !approx.is_empty() {
                        let widest = approx.iter().map(|nd| nd.accuracy_km).max().unwrap_or(0);
                        let within = if widest > 0 { format!(", up to \u{00B1}{} km", widest) } else { String::new() };
                        ui.label(egui::RichText::new(format!("\u{2248} {} of {} have no city in GeoIP{} \u{2014} not real locations",
                            approx.len(), n, within))
                            .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(200, 160, 90)));
                    }
                    let spread = c.members.iter().map(|&mi| &self.map_nodes[mi])
                        .filter(|nd| crate::core::infra::many_places(&nd.ip, &nd.org)).count();
                    if spread > 0 {
                        ui.label(egui::RichText::new(format!(
                            "\u{2248} {} of {} are CDN / anycast \u{2014} served from many cities, GeoIP shows one", spread, n))
                            .monospace().size(theme::FS_XS).color(egui::Color32::from_rgb(200, 160, 90)));
                    }
                    for &mi in c.members.iter().take(8) {
                        let nd = &self.map_nodes[mi];
                        let line = format!("{}{:<16} {:<18} {}",
                            if nd.live { "\u{25CF} " } else { "\u{25CB} " }, nd.ip,
                            nd.process.chars().take(18).collect::<String>(), nd.country);
                        ui.label(egui::RichText::new(line).monospace().size(theme::FS_XS).color(col_of(nd.cls)));
                    }
                    if n > 8 {
                        ui.label(egui::RichText::new(format!("+{} more \u{2014} click to zoom in", n - 8))
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    }
                    ui.label(egui::RichText::new("right-click to list every connection")
                        .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                }
            });
            if cresp.clicked() {
                if n == 1 { map_inspect = Some((primary.ip.clone(), primary.process.clone(), pos)); }
                else { zoom_to = Some(pos); }
            }
            if cresp.secondary_clicked() || preview_pick == Some(ci) {
                let members: Vec<&MapNode> = c.members.iter().map(|&mi| &self.map_nodes[mi]).collect();
                let (entries, total) = map_menu_entries(&members, &self.records, MAP_MENU_CAP);
                if !entries.is_empty() {
                    map_menu_open = Some(MapMenuState {
                        entries, total, endpoints: members.len(), selected: 0,
                        pos: cresp.interact_pointer_pos().unwrap_or(pos),
                    });
                }
            }
        }

        // ── 8. HOME (double ring; it breathes while traffic moves) ─
        {
            let hp = if animating { (now_t * 1.9 % std::f32::consts::TAU).sin() * 0.5 + 0.5 } else { 0.35 };
            painter.circle_filled(home, 13.0 + hp * 7.0,
                egui::Color32::from_rgba_unmultiplied(75, 210, 95, (22.0 * (1.0 - hp)) as u8));
            painter.circle_stroke(home, 7.0,
                egui::Stroke::new(1.2_f32, egui::Color32::from_rgba_unmultiplied(75, 185, 92, 160)));
            painter.circle_stroke(home, 4.5,
                egui::Stroke::new(0.7_f32, egui::Color32::from_rgba_unmultiplied(100, 220, 110, 90)));
            painter.circle_filled(home, 3.0, egui::Color32::from_rgb(175, 255, 185));
            // Above the door notches when EXPOSURE is on (U5).
            let label_up = if doors.is_some() { 18.0 } else { 12.0 };
            painter.text(egui::pos2(home.x, home.y - label_up), egui::Align2::CENTER_BOTTOM, "HOME",
                egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(110, 225, 120));
        }
        if animating { ui.ctx().request_repaint_after(std::time::Duration::from_millis(40)); }

        // ── 8b. Open doors as notches on HOME (U5) ────────────────
        // One notch per door other devices could knock on, coloured by how far
        // it reaches (EXPOSURE's own pill colours). Hover lists them; click
        // opens EXPOSURE.
        let mut open_exposure = false;
        let mut open_tools = false;
        let mut doors_open = 0usize;
        if let Some(doors) = &doors {
            // ThoughtSlayer's own decoys are tripwires, not exposure: no notch.
            let open: Vec<&ExposureDoor> = doors.iter().filter(|d| d.reach.open_to_others() && !d.decoy).collect();
            doors_open = open.len();
            let shown = open.len().min(32);
            let sw = if shown > 16 { 1.4_f32 } else { 2.0 };
            for (i, d) in open.iter().take(shown).enumerate() {
                let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * i as f32 / shown as f32;
                let dir = egui::vec2(a.cos(), a.sin());
                painter.line_segment([home + dir * 10.0, home + dir * 16.0], egui::Stroke::new(sw, theme::reach_pill(d.reach).0));
            }
            if view.contains(home) {
                let (mut net_in, mut lan_in) = (0usize, 0usize);
                for r in self.records.iter().filter(|r| r.inbound && !r.key.remote_addr.is_empty()
                    && !matches!(r.state.as_str(), "CLOSED" | "TIME_WAIT"))
                {
                    let ip = crate::utils::net::normalize_ip(&r.key.remote_addr);
                    if ip.parse::<std::net::IpAddr>().map_or(false, |a| a.is_loopback()) { continue; }
                    if crate::utils::net::is_local_ip(&ip) { lan_in += 1; } else { net_in += 1; }
                }
                let hit = egui::Rect::from_center_size(home, egui::vec2(34.0, 34.0));
                let hresp = ui.interact(hit, egui::Id::new("map_home_doors"), egui::Sense::click());
                if hresp.hovered() { ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand); }
                let hresp = hresp.on_hover_ui(|ui| {
                    ui.set_max_width(440.0);
                    let s = if open.len() == 1 { "" } else { "s" };
                    ui.label(egui::RichText::new(format!("HOME \u{2014} {} open door{} other devices could knock on", open.len(), s))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                    for d in open.iter().take(10) {
                        let what = d.info.map(|i| format!(" \u{2014} {}", i.name)).unwrap_or_default();
                        ui.label(egui::RichText::new(format!("{} {:<5} {:<12} {}{}", if d.tcp { "TCP" } else { "UDP" },
                            d.port, d.reach.label(), d.name, what))
                            .monospace().size(theme::FS_XS).color(theme::reach_pill(d.reach).0));
                    }
                    if open.len() > 10 {
                        ui.label(egui::RichText::new(format!("+{} more", open.len() - 10))
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    }
                    if net_in + lan_in > 0 {
                        ui.label(egui::RichText::new(format!(
                            "inbound now: {} from the internet (violet arcs) \u{2022} {} from your own network (no place on a world map)",
                            net_in, lan_in)).monospace().size(theme::FS_XS).color(theme::COLOR_INBOUND));
                    } else {
                        ui.label(egui::RichText::new("nothing outside is connected in right now")
                            .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT));
                    }
                    ui.label(egui::RichText::new("Windows Firewall decides who actually gets in \u{2022} click: open EXPOSURE")
                        .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                });
                if hresp.clicked() { open_exposure = true; }
            }
        }

        // ── 9. Overlays: title, legend + layer toggles, controls ──
        let plate = |r: egui::Rect| {
            painter.rect_filled(r, 4.0, egui::Color32::from_rgba_unmultiplied(4, 6, 8, 205));
            painter.rect_stroke(r, 4.0, egui::Stroke::new(1.0_f32, egui::Color32::from_rgba_unmultiplied(70, 90, 70, 110)));
        };
        {
            let r = egui::Rect::from_min_size(view.min + egui::vec2(8.0, 8.0), egui::vec2(292.0, 36.0));
            plate(r);
            painter.text(r.min + egui::vec2(10.0, 6.0), egui::Align2::LEFT_TOP, "GEO MAP \u{2014} LIVE WEAVE",
                egui::FontId::monospace(theme::FS_SM + 0.5), theme::P_PHOSPHOR);
            let sub = if self.world_map.is_ready() { "scroll/dbl-click zoom \u{2022} drag pan \u{2022} right-click" }
                      else { "loading basemap\u{2026}" };
            painter.text(r.min + egui::vec2(10.0, 21.0), egui::Align2::LEFT_TOP, sub,
                egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(120, 130, 110));
        }
        let (mut foe_n, mut fri_n, mut unk_n, mut rtn_n, mut live_n) = (0, 0, 0, 0, 0);
        for nd in &self.map_nodes {
            if !nd.live && !show_recent { continue; }
            match nd.cls {
                Classification::Foe => foe_n += 1,
                Classification::Friend => fri_n += 1,
                Classification::Unknown if nd.live && nd.routine => rtn_n += 1,
                Classification::Unknown => unk_n += 1,
            }
            if nd.live { live_n += 1; }
        }
        let recent_n = self.map_nodes.iter().filter(|n| !n.live).count();
        let mut toggle: Option<u8> = None;
        let mut pick_focus: Option<Option<String>> = None;
        // What the layers that are on mean (U5, U6) — one line each.
        let mut extra: Vec<(String, egui::Color32)> = Vec::new();
        if doors.is_some() {
            extra.push((format!("EXPOSURE  notch = open door ({}) \u{2022} colour = how far it reaches \u{2022} violet = inbound ({})",
                doors_open, inbound_drawn), theme::COLOR_INBOUND));
        }
        // Where the places come from — with the credit the data's licence asks
        // for, and a nudge when the data is old (addresses move over time).
        if let Some(i) = self.geo.city_info() {
            extra.push((format!("GEOIP  {} {}{}", i.name(), i.date(),
                i.attribution().map_or(String::new(), |a| format!(" \u{00B7} {}", a))), theme::COLOR_TEXT_DIM));
            let months = ((unix_now - i.built as f64) / (30.0 * 86_400.0)).floor();
            if months >= 4.0 {
                extra.push((format!("GEOIP data is {} months old \u{2014} some places may be off; update it in ACTIONS \u{2192} TOOLS", months),
                    theme::SEV_MEDIUM));
            }
        }
        if self.map_show_trails {
            let (places, fresh) = self.map_trails.counts(focus.as_deref());
            extra.push((format!("24H  faint trail = last 24 h ({} place{}) \u{2022} bright = first time today ({})",
                places, if places == 1 { "" } else { "s" }, fresh), theme::COLOR_ROUTINE));
        }
        {
            let grow = 12.0 * extra.len() as f32;
            let r = egui::Rect::from_min_size(egui::pos2(view.left() + 8.0, view.bottom() - 62.0 - grow), egui::vec2(500.0, 54.0 + grow));
            plate(r);
            for (i, (line, col)) in extra.iter().enumerate() {
                painter.text(egui::pos2(r.left() + 10.0, r.top() + 36.0 + 12.0 * i as f32), egui::Align2::LEFT_TOP, line,
                    egui::FontId::monospace(theme::FS_XS), *col);
            }
            let mut x = r.left() + 10.0;
            for (label, n, dot) in [("FOE", foe_n, col_of(Classification::Foe)), ("UNEXPLAINED", unk_n, col_of(Classification::Unknown)),
                                    ("ROUTINE", rtn_n, theme::COLOR_ROUTINE), ("FRIEND", fri_n, col_of(Classification::Friend))] {
                painter.circle_filled(egui::pos2(x + 4.0, r.top() + 13.0), 4.0, dot);
                let g = painter.layout_no_wrap(format!("{} {}", n, label), egui::FontId::monospace(theme::FS_XS), theme::COLOR_TEXT);
                let w = g.size().x;
                painter.galley(egui::pos2(x + 12.0, r.top() + 13.0 - g.size().y / 2.0), g, theme::COLOR_TEXT);
                x += w + 26.0;
            }
            let approx_n = self.map_nodes.iter().filter(|n| n.approx && (n.live || show_recent)).count();
            painter.text(egui::pos2(r.left() + 10.0, r.top() + 24.0), egui::Align2::LEFT_TOP,
                format!("{} live \u{2022} {} recent \u{2022} {} \u{2248}country-only \u{2022} {:.1}\u{00D7}",
                    live_n, recent_n, approx_n, self.map_zoom),
                egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(130, 135, 120));
            // Layer toggles.
            let mut tx = r.left() + 10.0;
            for (i, (label, on, tip)) in [
                ("ARCS", self.map_show_arcs, ""), ("MESH", self.map_show_mesh, ""), ("RECENT", self.map_show_recent, ""),
                ("EXPOSURE", self.map_show_exposure,
                 "Open doors on this computer as notches on HOME (colour = how far they reach), and connections someone else opened as violet arcs into it"),
                ("24H", self.map_show_trails,
                 "Faint trails to everywhere programs went in the last 24 hours \u{2014} brighter where it was the first time today"),
            ].into_iter().enumerate() {
                let g = painter.layout_no_wrap(label.to_string(), egui::FontId::monospace(theme::FS_XS), theme::COLOR_TEXT);
                let br = egui::Rect::from_min_size(egui::pos2(tx, r.bottom() - 17.0), egui::vec2(g.size().x + 12.0, 14.0));
                let bresp = ui.interact(br, egui::Id::new(("map_layer", i)), egui::Sense::click());
                let bresp = if tip.is_empty() { bresp } else { bresp.on_hover_text(tip) };
                let (fg, bg) = if on { (egui::Color32::from_rgb(12, 14, 10), theme::P_PHOSPHOR) }
                               else { (egui::Color32::from_rgb(140, 135, 110), egui::Color32::from_rgb(24, 24, 18)) };
                painter.rect_filled(br, 3.0, if bresp.hovered() && !on { egui::Color32::from_rgb(40, 38, 26) } else { bg });
                painter.galley_with_override_text_color(
                    egui::pos2(br.left() + 6.0, br.center().y - g.size().y / 2.0), g, fg);
                if bresp.clicked() { toggle = Some(i as u8); }
                tx = br.right() + 6.0;
            }
            // U7: pick one program to show (the MONITOR program menu has the same).
            {
                let g = painter.layout_no_wrap("PROGRAM \u{25BE}".to_string(), egui::FontId::monospace(theme::FS_XS), theme::COLOR_TEXT);
                let br = egui::Rect::from_min_size(egui::pos2(tx + 8.0, r.bottom() - 17.0), egui::vec2(g.size().x + 12.0, 14.0));
                let bresp = ui.interact(br, egui::Id::new("map_focus_btn"), egui::Sense::click())
                    .on_hover_text("Show one program on the map \u{2014} everything else dims");
                let on = focusing;
                let (fg, bg) = if on { (egui::Color32::from_rgb(12, 14, 10), theme::P_PHOSPHOR) }
                               else { (egui::Color32::from_rgb(140, 135, 110), egui::Color32::from_rgb(24, 24, 18)) };
                painter.rect_filled(br, 3.0, if bresp.hovered() && !on { egui::Color32::from_rgb(40, 38, 26) } else { bg });
                painter.galley_with_override_text_color(
                    egui::pos2(br.left() + 6.0, br.center().y - g.size().y / 2.0), g, fg);
                let popup_id = egui::Id::new("map_focus_pick");
                if bresp.clicked() { ui.memory_mut(|m| m.toggle_popup(popup_id)); }
                // Preview only, once the map has something to list.
                if self.preview_map_pick && self.map_nodes.iter().any(|n| n.live) {
                    self.preview_map_pick = false;
                    ui.memory_mut(|m| m.open_popup(popup_id));
                }
                if ui.memory(|m| m.is_popup_open(popup_id)) {
                    // Programs on the map now, most connections first (named
                    // programs only — "<exited>" and the like can't be shown).
                    let mut progs: Vec<(String, usize)> = Vec::new();
                    for n in self.map_nodes.iter().filter(|n| n.live && !n.process.is_empty()
                        && !crate::core::process_resolver::is_placeholder_name(&n.process))
                    {
                        match progs.iter_mut().find(|p| p.0.eq_ignore_ascii_case(&n.process)) {
                            Some(p) => p.1 += n.conns,
                            None => progs.push((n.process.clone(), n.conns)),
                        }
                    }
                    progs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase())));
                    egui::popup::popup_above_or_below_widget(ui, popup_id, &bresp, egui::AboveOrBelow::Above,
                        egui::PopupCloseBehavior::CloseOnClickOutside, |ui| {
                        ui.set_min_width(300.0);
                        if focusing && ui.button(egui::RichText::new("Show every program").monospace().size(theme::FS_XS)).clicked() {
                            pick_focus = Some(None);
                        }
                        if progs.is_empty() {
                            ui.label(egui::RichText::new("No program is connected to a place on the map right now")
                                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        }
                        egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                            for (name, conns) in &progs {
                                let sel = focus.as_deref().map_or(false, |f| f.eq_ignore_ascii_case(name));
                                if ui.selectable_label(sel, egui::RichText::new(format!("{:<24} {} conn", name, conns))
                                    .monospace().size(theme::FS_XS)).clicked() {
                                    pick_focus = Some(Some(name.clone()));
                                }
                            }
                        });
                    });
                    if pick_focus.is_some() { ui.memory_mut(|m| m.close_popup()); }
                }
            }
        }
        // U7 chip under the title: which program the map shows; click clears it.
        let mut clear_focus = false;
        if let Some(f) = &focus {
            let here: Vec<&MapNode> = self.map_nodes.iter().filter(|n| n.focused && n.live).collect();
            let mut text = if here.is_empty() {
                format!("SHOWING  {}  \u{2014} not connected to any place on the map right now", f)
            } else {
                let rate = if etw_on {
                    format!(" \u{2022} {}/s", crate::utils::net::format_bytes(here.iter().map(|n| n.focus_bps as f64).sum()))
                } else { String::new() };
                format!("SHOWING  {}  \u{2014} {} place{} now{}", f, here.len(), if here.len() == 1 { "" } else { "s" }, rate)
            };
            if self.map_show_trails {
                let (places, _) = self.map_trails.counts(Some(f));
                text.push_str(&format!(" \u{2022} 24 h: {}", places));
            }
            let g = painter.layout_no_wrap(text, egui::FontId::monospace(theme::FS_XS + 0.5), theme::P_PHOSPHOR);
            let r = egui::Rect::from_min_size(view.min + egui::vec2(8.0, 50.0), egui::vec2(g.size().x + 40.0, 20.0));
            plate(r);
            painter.galley(egui::pos2(r.left() + 10.0, r.center().y - g.size().y / 2.0), g, theme::P_PHOSPHOR);
            let cresp = ui.interact(r, egui::Id::new("map_focus_chip"), egui::Sense::click())
                .on_hover_text("Show every program again");
            painter.text(egui::pos2(r.right() - 14.0, r.center().y), egui::Align2::CENTER_CENTER, "\u{00D7}",
                egui::FontId::monospace(theme::FS_SM), if cresp.hovered() { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT });
            if cresp.clicked() { clear_focus = true; }
        }
        match toggle {
            Some(0) => self.map_show_arcs = !self.map_show_arcs,
            Some(1) => self.map_show_mesh = !self.map_show_mesh,
            Some(2) => self.map_show_recent = !self.map_show_recent,
            Some(3) => self.map_show_exposure = !self.map_show_exposure,
            Some(4) => self.map_show_trails = !self.map_show_trails,
            _ => {}
        }
        if clear_focus { self.set_map_focus(None); }
        if let Some(p) = pick_focus { self.set_map_focus(p); }
        if open_exposure { self.navigate_to(Place::Exposure); }
        if self.map_nodes.is_empty() {
            // Say why the map is empty: with no GeoIP database nothing can be
            // placed, which is not the same as "nothing to place" (first run).
            let no_db = !self.geo.has_database();
            let (msg, w) = if no_db { ("No GeoIP database yet \u{2014} click to get one in ACTIONS \u{2192} TOOLS", 500.0) }
                           else { ("No geolocated connections yet", 300.0) };
            let r = egui::Rect::from_center_size(view.center(), egui::vec2(w, 30.0));
            plate(r);
            painter.text(r.center(), egui::Align2::CENTER_CENTER, msg,
                egui::FontId::monospace(theme::FS_SM), egui::Color32::from_rgb(150, 150, 120));
            if no_db {
                let resp = ui.interact(r, egui::Id::new("map_get_geoip"), egui::Sense::click());
                if resp.hovered() { ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand); }
                let resp = resp.on_hover_text(format!(
                    "Opens TOOLS. The free DB-IP Lite databases (about {} MB) download only when you press UPDATE there.",
                    crate::core::geo_update::APPROX_MB));
                if resp.clicked() { open_tools = true; }
            }
        }
        if open_tools { self.view = MainView::Actions; self.action_view.show_tools_tab(); }

        // Control stack (top-right): zoom in/out, fit world, home, dock/undock.
        {
            let bw = 46.0;
            let bh = 24.0;
            let mut y = view.top() + 8.0;
            let x = view.right() - bw - 8.0;
            let dock_label = if full_view { "DOCK" } else { "FULL" };
            let dock_tip = if full_view { "Dock back into the MONITOR bottom panel" } else { "Open the map full-window (MAP view)" };
            let buttons: [(&str, &str); 5] = [
                ("+", "Zoom in"), ("\u{2212}", "Zoom out"), ("FIT", "Fit the whole world"),
                ("HOME", "Center on HOME"), (dock_label, dock_tip),
            ];
            for (i, (label, tip)) in buttons.iter().enumerate() {
                let r = egui::Rect::from_min_size(egui::pos2(x, y), egui::vec2(bw, bh));
                let b = ui.put(r, egui::Button::new(egui::RichText::new(*label).monospace().size(theme::FS_SM)
                        .color(egui::Color32::from_rgb(190, 205, 170)))
                    .fill(egui::Color32::from_rgba_unmultiplied(8, 14, 10, 220))
                    .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(55, 85, 55))))
                    .on_hover_text(*tip);
                if b.clicked() {
                    match i {
                        0 => zoom_at(&mut self.map_center, &mut self.map_zoom, view.center(), 1.6),
                        1 => zoom_at(&mut self.map_center, &mut self.map_zoom, view.center(), 1.0 / 1.6),
                        2 => { self.map_zoom = min_zoom; self.map_center = egui::Vec2::ZERO; }
                        3 => { self.map_center = egui::vec2(self.home_lon, self.home_lat); self.map_zoom = self.map_zoom.max(1.0); }
                        _ => {
                            if full_view { self.view = MainView::Monitor; self.bottom_tab = BottomTab::Map; }
                            else { self.view = MainView::Map; }
                        }
                    }
                }
                y += bh + 4.0;
                if i == 1 { y += 6.0; }
            }
        }

        if let Some(p) = zoom_to { zoom_at(&mut self.map_center, &mut self.map_zoom, p, 2.5); }
        if let Some((ip, p, at)) = map_inspect { self.open_inspect(ip, p, Some(at)); }
        if preview_pick.is_some() && map_menu_open.is_some() { self.preview_map_menu = false; }
        if let Some(m) = map_menu_open { self.map_menu = Some(m); }

        // Stateful right-click context menu for the selected map marker. One
        // connection: its details + actions, as before. Several: a list of all
        // of them (click one to act on it, double-click to inspect it), then
        // the selected one's details + actions.
        if let Some(menu) = self.map_menu.clone() {
            let mut close = false;
            let mut select:       Option<usize> = None;
            let mut menu_explain: Option<&'static str> = None;
            let mut menu_action:  Option<TableAction> = None;
            let mut menu_inspect: Option<(String, String)> = None;
            let sel = menu.selected.min(menu.entries.len().saturating_sub(1));
            let many = menu.entries.len() > 1;
            let area = egui::Area::new(egui::Id::new("map_ctx_menu"))
                .order(egui::Order::Foreground)
                .fixed_pos(menu.pos)
                .constrain(true)
                .show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| {
                        let Some(cur) = menu.entries.get(sel) else { close = true; return };
                        ui.set_max_width(if many { 440.0 } else { 220.0 });
                        if many {
                            ui.label(egui::RichText::new(format!("{} endpoint(s) \u{2022} {} connection(s)",
                                menu.endpoints, menu.total)).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                            ui.label(egui::RichText::new("click a row to act on it \u{2022} double-click to inspect")
                                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                            const ROW_H: f32 = 15.0;
                            let row_w = 424.0;
                            egui::ScrollArea::vertical()
                                .id_source("map_ctx_list")
                                .max_height(ROW_H * 12.0)
                                .auto_shrink([false, true])
                                .show_rows(ui, ROW_H, menu.entries.len(), |ui, range| {
                                    for i in range {
                                        let e = &menu.entries[i];
                                        let (rect, resp) = ui.allocate_exact_size(egui::vec2(row_w, ROW_H), egui::Sense::click());
                                        let p = ui.painter();
                                        if i == sel {
                                            p.rect_filled(rect, 2.0, theme::COLOR_SELECTION);
                                        } else if resp.hovered() {
                                            p.rect_filled(rect, 2.0, theme::COLOR_RULE);
                                        }
                                        let c = col_of(e.cls);
                                        p.text(rect.left_center() + egui::vec2(4.0, 0.0), egui::Align2::LEFT_CENTER,
                                            map_menu_row_text(e, unix_now), egui::FontId::monospace(theme::FS_XS),
                                            if e.live { c } else { with_a(c, 150) });
                                        if resp.clicked() { select = Some(i); }
                                        if resp.double_clicked() {
                                            menu_inspect = Some((e.ip.clone(), e.process.clone()));
                                            close = true;
                                        }
                                    }
                                });
                            if menu.total > menu.entries.len() {
                                ui.label(egui::RichText::new(format!("+{} more \u{2014} zoom in to split this marker",
                                    menu.total - menu.entries.len())).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                            }
                            ui.separator();
                        }
                        // The connection the actions apply to.
                        let addr = if cur.port > 0 { format!("{} :{}", cur.ip, cur.port) } else { cur.ip.clone() };
                        ui.label(egui::RichText::new(addr).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                        let who = match (cur.process.is_empty(), cur.pid) {
                            (true, _)  => String::new(),
                            (false, 0) => cur.process.clone(),
                            (false, p) => format!("{} (pid {}) \u{2022} {}", cur.process, p, cur.state.to_ascii_lowercase()),
                        };
                        for line in [&who, &cur.country, &cur.org] {
                            if !line.is_empty() {
                                ui.label(egui::RichText::new(line.as_str()).monospace().size(theme::FS_XS)
                                    .color(theme::COLOR_TEXT_DIM));
                            }
                        }
                        ui.separator();
                        if ui.button("\u{2714} Mark Friend").clicked() {
                            menu_action = Some(TableAction::MarkFriend(cur.ip.clone())); close = true;
                        }
                        if ui.button("\u{2716} Mark Foe").clicked() {
                            menu_action = Some(TableAction::MarkFoe(cur.ip.clone())); close = true;
                        }
                        if ui.button("\u{1F6AB} Block IP").clicked() {
                            menu_action = Some(TableAction::BlockIP(cur.ip.clone())); close = true;
                        }
                        if ui.button("\u{1F50D} Inspect").clicked() {
                            menu_inspect = Some((cur.ip.clone(), cur.process.clone())); close = true;
                        }
                        if ui.button("\u{1F4CB} Copy IP").clicked() {
                            menu_action = Some(TableAction::CopyIP(cur.ip.clone())); close = true;
                        }
                        let verdict = field_guide::for_classification(cur.cls);
                        if ui.button(format!("\u{1F4D6} Explain: {}", verdict.term)).on_hover_text(verdict.plain).clicked() {
                            menu_explain = Some(verdict.id); close = true;
                        }
                    });
                });
            if area.response.clicked_elsewhere() { close = true; }
            if let Some(i) = select {
                if let Some(m) = self.map_menu.as_mut() { m.selected = i; }
            }
            if let Some(a) = menu_action  { self.table.pending_actions.push(a); }
            // Anchor at the right-click point (on the node), not the menu item.
            if let Some((ip, p)) = menu_inspect { self.open_inspect(ip, p, Some(menu.pos)); }
            if let Some(id) = menu_explain { self.explain(id); }
            if close { self.map_menu = None; }
        }
    }

    /// Build the GRAPH tab's logical model (HOME → process → IP [→ country]
    /// nodes + weighted edges) from the live records. Called only when the
    /// cache in `show_graph_tab` is stale.
    fn build_graph_model(&self, now: f64, key: (u64, bool)) -> GraphModel {
        // Skip loopback / private / link-local — the graph shows external peers.
        let is_public = |ip: &str| -> bool {
            if ip.is_empty() { return false; }
            let low = ip.to_lowercase();
            if ip.starts_with("127.") || low.starts_with("::1") || ip == "0.0.0.0" || ip == "::"
                || ip.starts_with("169.254.") || low.starts_with("fe80")
                || ip.starts_with("192.168.") || ip.starts_with("10.")
                || low.starts_with("fc") || low.starts_with("fd")
            { return false; }
            if ip.starts_with("172.") {
                if let Some(o2) = ip.split('.').nth(1).and_then(|n| n.parse::<u8>().ok()) {
                    if (16..=31).contains(&o2) { return false; }
                }
            }
            true
        };

        // Pre-pass: pick the most-recently-active MAX_NODES public IPs so a
        // connection storm can't blow past the layout's node budget.
        let mut ip_last: HashMap<&str, f64> = HashMap::new();
        for rec in &self.records {
            let ip = rec.key.remote_addr.as_str();
            if !is_public(ip) { continue; }
            let e = ip_last.entry(ip).or_insert(0.0);
            if rec.last_seen > *e { *e = rec.last_seen; }
        }
        let total_ips = ip_last.len();
        let kept_ips: std::collections::HashSet<String> = if total_ips > MAX_NODES {
            let mut v: Vec<(&str, f64)> = ip_last.iter().map(|(k, v)| (*k, *v)).collect();
            v.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
            v.into_iter().take(MAX_NODES).map(|(k, _)| k.to_string()).collect()
        } else {
            ip_last.keys().map(|k| k.to_string()).collect()
        };
        let truncated = total_ips.saturating_sub(kept_ips.len());
        let group_country = key.1;

        // ── Build the logical graph from live records ──────────────
        let mut meta: HashMap<String, GMeta> = HashMap::new();
        // Weighted edges: parent→child id, with a per-edge connection weight.
        let mut edges: HashMap<(String, String), u32> = HashMap::new();
        meta.insert(HOME_ID.to_string(), GMeta {
            kind: GKind::Home, label: "HOME".into(), cls: Classification::Friend,
            count: 0, ip: String::new(), process: String::new(), pid: 0, port: 0,
            org: String::new(), country: String::new(), cc: String::new(),
            is_foe: false, honeypot: false, policy: false, last_seen: now, routine: false,
        });

        for rec in &self.records {
            let ip = rec.key.remote_addr.clone();
            if !kept_ips.contains(&ip) { continue; }
            let proc_raw = if rec.process_name.is_empty() { "?".to_string() } else { rec.process_name.clone() };
            let proc_id  = format!("proc:{}", proc_raw.to_lowercase());
            let ip_id    = format!("ip:{}", ip);

            // Process node (aggregate).
            let pe = meta.entry(proc_id.clone()).or_insert_with(|| GMeta {
                kind: GKind::Process, label: proc_raw.clone(), cls: Classification::Unknown,
                count: 0, ip: String::new(), process: proc_raw.clone(), pid: 0, port: 0,
                org: String::new(), country: String::new(), cc: String::new(),
                is_foe: false, honeypot: false, policy: false, last_seen: 0.0, routine: false,
            });
            pe.count += 1;
            pe.honeypot |= rec.honeypot_suspect;
            pe.policy   |= rec.policy_violation;
            if rec.last_seen > pe.last_seen { pe.last_seen = rec.last_seen; }

            // IP node (dedupe; prefer a non-Unknown classification as representative).
            let is_foe = matches!(rec.classification, Classification::Foe)
                || rec.intel_hit || rec.policy_violation;
            let routine = rec.classification == Classification::Unknown && rec.evidence.routine;
            match meta.get_mut(&ip_id) {
                Some(existing) => {
                    existing.count += 1;
                    existing.routine  &= routine;
                    existing.is_foe   |= is_foe;
                    existing.honeypot |= rec.honeypot_suspect;
                    existing.policy   |= rec.policy_violation;
                    if rec.last_seen > existing.last_seen { existing.last_seen = rec.last_seen; }
                    if matches!(existing.cls, Classification::Unknown)
                        && !matches!(rec.classification, Classification::Unknown)
                    {
                        existing.cls     = rec.classification;
                        existing.process = proc_raw.clone();
                        existing.pid     = rec.pid;
                        existing.port    = rec.key.remote_port;
                    }
                }
                None => {
                    meta.insert(ip_id.clone(), GMeta {
                        kind: GKind::Ip, label: ip.clone(), cls: rec.classification,
                        count: 1, ip: ip.clone(), process: proc_raw.clone(), pid: rec.pid,
                        port: rec.key.remote_port, org: rec.geo.asn.clone(),
                        country: rec.geo.display(),
                        cc: rec.geo.country_code.trim().to_uppercase(),
                        is_foe, honeypot: rec.honeypot_suspect, policy: rec.policy_violation,
                        last_seen: rec.last_seen, routine,
                    });
                }
            }

            *edges.entry((HOME_ID.to_string(), proc_id.clone())).or_insert(0) += 1;
            *edges.entry((proc_id.clone(), ip_id.clone())).or_insert(0) += 1;

            // Optional country tier — clusters endpoints by geography.
            if group_country {
                let cc = rec.geo.country_code.trim().to_uppercase();
                if !cc.is_empty() {
                    let cc_id = format!("cc:{}", cc);
                    let ce = meta.entry(cc_id.clone()).or_insert_with(|| GMeta {
                        kind: GKind::Country, label: cc.clone(), cls: Classification::Unknown,
                        count: 0, ip: String::new(), process: String::new(), pid: 0, port: 0,
                        org: String::new(), country: cc.clone(), cc: cc.clone(),
                        is_foe: false, honeypot: false, policy: false, last_seen: 0.0, routine: false,
                    });
                    ce.count += 1;
                    if rec.last_seen > ce.last_seen { ce.last_seen = rec.last_seen; }
                    *edges.entry((ip_id.clone(), cc_id)).or_insert(0) += 1;
                }
            }
        }

        let node_ids: Vec<String> = meta.keys().cloned().collect();
        // Weighted edge list (rendering + neighbourhood) and plain pairs (for the
        // physics engine, which is weight-agnostic).
        let edge_list: Vec<(String, String, u32)> =
            edges.iter().map(|((a, b), w)| (a.clone(), b.clone(), *w)).collect();
        let edge_pairs: Vec<(String, String)> =
            edges.keys().cloned().collect();
        let max_w: u32 = edge_list.iter().map(|(_, _, w)| *w).max().unwrap_or(1).max(1);
        let max_ip_count: u32 = meta.values()
            .filter(|m| m.kind == GKind::Ip)
            .map(|m| m.count).max().unwrap_or(1).max(1);

        // Order-independent topology signature (wrapping sum of per-id / per-edge
        // hashes): the physics engine only re-syncs and re-relaxes when the node
        // or edge SET changes, not on every rebuild (e.g. the 2 s safety refresh
        // or a classification change, which only affects colours).
        fn h64<T: std::hash::Hash>(v: &T) -> u64 {
            use std::hash::Hasher;
            let mut hs = std::collections::hash_map::DefaultHasher::new();
            v.hash(&mut hs);
            hs.finish()
        }
        let mut topo_sig: u64 = node_ids.len() as u64;
        for id in &node_ids { topo_sig = topo_sig.wrapping_add(h64(&("n", id))); }
        for (x, y) in &edge_pairs { topo_sig = topo_sig.wrapping_add(h64(&("e", x, y))); }

        GraphModel { meta, node_ids, edge_list, edge_pairs, max_w, max_ip_count, truncated,
                     key, built_at: now, topo_sig }
    }

    fn show_graph_tab(&mut self, ui: &mut egui::Ui) {
        let _span = crate::utils::perf::span("show_graph_tab"); // TS_PERF=1 only
        // Two clocks: `t` is egui's monotonic time (drives flow dots + pulse);
        // `now` is unix wall-clock (compared against record last_seen / spawn time
        // for heat-decay and the spawn-in reveal).
        let t = ui.ctx().input(|i| i.time) as f32;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        // G8: motion = bytes. Rates per edge and per node from the ETW totals
        // on the records, over steady 2 s windows, only while this tab is shown.
        // Frames are requested only while something moves (end of this fn).
        let etw_on = self.etw.is_available();
        let mut animating = false;
        if etw_on && self.graph_rates.due(now) {
            let mut totals: HashMap<u64, (u64, u64)> = HashMap::new();
            for r in &self.records {
                if (r.tx_bytes == 0 && r.rx_bytes == 0) || r.key.remote_addr.is_empty() { continue; }
                let proc_id = format!("proc:{}",
                    if r.process_name.is_empty() { "?".to_string() } else { r.process_name.to_lowercase() });
                let ip_id = format!("ip:{}", r.key.remote_addr);
                for k in [graph_edge_key(&proc_id, &ip_id), graph_edge_key(HOME_ID, &proc_id), graph_edge_key("", &ip_id)] {
                    let e = totals.entry(k).or_insert((0, 0));
                    e.0 += r.tx_bytes;
                    e.1 += r.rx_bytes;
                }
            }
            self.graph_rates.update(now, totals);
        }

        // ── Logical graph model (cached) ───────────────────────────
        // Rebuilt only when the record set changes (`records_gen`), the country
        // tier is toggled, or every 2 s as a safety net — it used to be rebuilt
        // from every record on every frame at the tab's 30 fps (format!/
        // to_lowercase/geo.display() + String-keyed HashMap inserts per record).
        let group_country = self.graph_group_country;
        let color_heat = self.graph_color_heat;
        let key = (self.records_gen, group_country);
        let stale = match &self.graph_model {
            Some(m) => m.key != key || now - m.built_at > 2.0,
            None => true,
        };
        if stale {
            let model = std::rc::Rc::new(self.build_graph_model(now, key));
            // Spawn-in bookkeeping: remember when each id was first seen, prune departed.
            {
                let present: std::collections::HashSet<&str> =
                    model.node_ids.iter().map(|s| s.as_str()).collect();
                self.graph_seen.retain(|k, _| present.contains(k.as_str()));
                for id in &model.node_ids {
                    self.graph_seen.entry(id.clone()).or_insert(now);
                }
            }
            self.graph_model = Some(model);
        }
        let model = self.graph_model.clone().expect("built above");
        let topology_gen = model.topo_sig;
        let meta = &model.meta;
        let node_ids = &model.node_ids;
        let edge_list = &model.edge_list;
        let edge_pairs = &model.edge_pairs;
        let max_w = model.max_w;
        let max_ip_count = model.max_ip_count;
        let truncated = model.truncated;

        // Lite-mode past a node threshold: drop the expensive per-frame flourishes
        // (flow dots, cluster hulls, glow) so a full 300-node graph stays fluid.
        let lite = node_ids.len() > 220;

        // ── Canvas ─────────────────────────────────────────────────
        let (resp, painter) = ui.allocate_painter(ui.available_size(), egui::Sense::click_and_drag());
        let rect   = resp.rect;
        let center = rect.center();
        let cull   = rect.expand(24.0);

        // ── Zoom (scroll toward cursor) ────────────────────────────
        let mut zoom = self.graph.zoom;
        let mut pan  = self.graph.pan;
        {
            let scroll = ui.ctx().input(|i| i.smooth_scroll_delta.y);
            let cursor = ui.ctx().input(|i| i.pointer.hover_pos());
            if scroll.abs() > 0.5 {
                if let Some(c) = cursor {
                    if rect.contains(c) {
                        let factor = (1.0 + scroll * 0.0015).clamp(0.90, 1.10);
                        let world_at_cursor = (c - center - pan) / zoom;
                        zoom = (zoom * factor).clamp(0.25, 4.0);
                        pan = (c - center) - world_at_cursor * zoom;
                    }
                }
            }
        }

        // Radius (screen px, constant so nodes stay clickable at any zoom).
        let radius_of = |m: &GMeta| -> f32 {
            match m.kind {
                GKind::Home    => 10.0,
                GKind::Process => 6.0 + (m.count.min(30) as f32) * 0.15,
                GKind::Ip      => 5.0 + (m.count.min(30) as f32) * 0.12,
                GKind::Country => 8.0,
            }
        };

        // ── Drag: node reposition, or background pan ───────────────
        let pointer = ui.ctx().input(|i| i.pointer.interact_pos());
        if resp.drag_started() {
            self.graph_drag = None;
            if let Some(p) = pointer {
                let mut best: Option<(String, f32)> = None;
                for id in node_ids.iter() {
                    if id == HOME_ID { continue; }
                    let sp = center + self.graph.world_of(id) * zoom + pan;
                    let d  = sp.distance(p);
                    let r  = meta.get(id).map(|m| radius_of(m)).unwrap_or(5.0) + 4.0;
                    if d <= r && best.as_ref().map_or(true, |(_, bd)| d < *bd) {
                        best = Some((id.clone(), d));
                    }
                }
                self.graph_drag = best.map(|(id, _)| id);
            }
        }
        if resp.dragged() {
            match self.graph_drag.clone() {
                Some(id) => {
                    if let Some(p) = pointer {
                        self.graph.set_world(&id, (p - center - pan) / zoom);
                    }
                }
                None => { pan += resp.drag_delta(); }
            }
        }
        if resp.drag_stopped() { self.graph_drag = None; }

        // Commit pan/zoom, then relax the layout (dragged node stays pinned).
        self.graph.zoom = zoom;
        self.graph.pan  = pan;
        let pinned = self.graph_drag.clone();
        self.graph.step_gen(node_ids, edge_pairs, pinned.as_deref(), topology_gen);
        if !self.graph.is_settled() { animating = true; } // the layout is still relaxing

        // Final transform is now fixed for the frame — precompute every node's
        // screen position once so the draw/interaction passes don't re-borrow
        // self.graph.
        let zoom = self.graph.zoom;
        let pan  = self.graph.pan;
        let mut screen: HashMap<String, egui::Pos2> = HashMap::with_capacity(node_ids.len());
        for id in node_ids.iter() {
            screen.insert(id.clone(), center + self.graph.world_of(id) * zoom + pan);
        }
        let sp_of = |id: &str| -> egui::Pos2 { screen.get(id).copied().unwrap_or(center) };

        // ── Focus mode: 1-hop neighbourhood of the clicked node ────
        let neighbors: Option<std::collections::HashSet<String>> =
            self.graph_focus.as_ref().map(|f| graph_neighborhood(f, &edge_list));
        let node_focus = |id: &str| -> f32 {
            match &neighbors {
                Some(set) => if set.contains(id) { 1.0 } else { 0.15 },
                None => 1.0,
            }
        };
        let edge_focus = |a: &str, b: &str| -> f32 {
            match &neighbors {
                Some(set) => if set.contains(a) && set.contains(b) { 1.0 } else { 0.15 },
                None => 1.0,
            }
        };

        // Apply an alpha to a solid colour (heat-decay / focus-dim reveal the
        // near-black canvas underneath).
        let fade = |c: egui::Color32, a: f32| -> egui::Color32 {
            egui::Color32::from_rgba_unmultiplied(
                c.r(), c.g(), c.b(), (a.clamp(0.0, 1.0) * 255.0) as u8)
        };

        // ── Cluster-hull islands (item 7) — drawn behind everything ─
        if group_country && !lite {
            // Group visible IP screen positions by country code.
            let mut groups: std::collections::HashMap<String, Vec<egui::Pos2>> =
                std::collections::HashMap::new();
            for id in node_ids.iter() {
                let m = &meta[id];
                if m.kind != GKind::Ip || m.cc.is_empty() { continue; }
                groups.entry(m.cc.clone()).or_default().push(sp_of(id));
            }
            // Stable palette: sort keys so a country keeps its colour frame-to-frame.
            let palette = [
                egui::Color32::from_rgb(90, 140, 200), egui::Color32::from_rgb(200, 150, 90),
                egui::Color32::from_rgb(140, 200, 120), egui::Color32::from_rgb(200, 110, 160),
                egui::Color32::from_rgb(120, 180, 200), egui::Color32::from_rgb(190, 190, 110),
                egui::Color32::from_rgb(170, 130, 210), egui::Color32::from_rgb(210, 130, 110),
            ];
            let mut keys: Vec<&String> = groups.keys().collect();
            keys.sort();
            for (idx, cc) in keys.iter().enumerate() {
                let pts = &groups[*cc];
                if pts.len() < 3 { continue; }
                let hull = graph_convex_hull(pts);
                if hull.len() < 3 || graph_polygon_area(&hull) < 400.0 { continue; }
                // Expand the hull outward from its centroid for padding.
                let n = hull.len() as f32;
                let centroid = hull.iter().fold(egui::Vec2::ZERO, |acc, p| acc + p.to_vec2()) / n;
                let expanded: Vec<egui::Pos2> = hull.iter()
                    .map(|p| {
                        let outward = p.to_vec2() - centroid;
                        let len = outward.length().max(1.0);
                        (p.to_vec2() + outward / len * 14.0).to_pos2()
                    })
                    .collect();
                let col = palette[idx % palette.len()];
                painter.add(egui::Shape::convex_polygon(
                    expanded,
                    fade(col, 0.03),
                    egui::Stroke::new(1.0_f32, fade(col, 0.08)),
                ));
            }
        }

        // ── Draw edges (weight → width/alpha, heat decay, focus dim) ─
        for (a, b, w) in edge_list.iter() {
            let pa = sp_of(a);
            let pb = sp_of(b);
            if !cull.contains(pa) && !cull.contains(pb) { continue; }
            let child_foe = meta.get(b).map(|m| m.is_foe).unwrap_or(false);
            let base = if a.starts_with("proc:") && child_foe {
                egui::Color32::from_rgb(150, 60, 54)
            } else if a == HOME_ID {
                egui::Color32::from_rgb(96, 82, 46)
            } else if b.starts_with("cc:") {
                egui::Color32::from_rgb(44, 84, 96)
            } else {
                egui::Color32::from_rgb(64, 64, 46)
            };
            let child_last = meta.get(b).map(|m| m.last_seen).unwrap_or(now);
            let heat  = graph_heat(now, child_last);
            let width = graph_edge_width(*w, max_w);
            let s     = (*w as f32 / max_w as f32).clamp(0.0, 1.0);
            // ROUTINE (explained) conversations recede (G8).
            let quiet = if meta.get(b).map_or(false, |m| m.routine) { 0.6 } else { 1.0 };
            let alpha = (0.45 + 0.55 * s) * heat * edge_focus(a, b) * quiet;
            painter.line_segment([pa, pb], egui::Stroke::new(width, fade(base, alpha)));
        }

        // ── Flow dots (G8: they carry real bytes) + arrowheads ───────
        // Dots only where bytes moved in the last 2 s window: count and speed
        // from bytes/s (`map_flow_packets` — the MAP's rules), outward for an
        // upload, inward for a download. Idle edges are still; without ETW
        // nothing moves (activity unknown). ROUTINE flows are quiet.
        if !lite {
            for (a, b, _) in edge_list.iter() {
                let pa = sp_of(a);
                let pb = sp_of(b);
                if !cull.contains(pa) && !cull.contains(pb) { continue; }
                let child_last = meta.get(b).map(|m| m.last_seen).unwrap_or(now);
                let heat = graph_heat(now, child_last);
                let foc  = edge_focus(a, b);
                if heat < 0.35 || foc < 0.5 { continue; } // only live, in-focus edges
                let child = meta.get(b);
                let child_foe = child.map_or(false, |m| m.is_foe);
                let quiet = child.map_or(false, |m| m.routine);
                let flow_col = if child_foe { theme::COLOR_FOE }
                               else if quiet { theme::COLOR_ROUTINE }
                               else { theme::COLOR_GOLD_BRIGHT };
                if !b.starts_with("cc:") { // the country tier groups; it carries no traffic
                    let (up, down) = self.graph_rates.get(&graph_edge_key(a, b));
                    let (packets, speed) = map_flow_packets(etw_on.then_some(up + down));
                    if packets > 0 {
                        animating = true;
                        // Phase-offset each edge so dots don't march in lockstep.
                        let phase = (graph_hash(a).wrapping_add(graph_hash(b)) as f32) * 0.618_034;
                        let strength = heat * if quiet { 0.6 } else { 1.0 };
                        for k in 0..packets {
                            let p = (t * speed + phase + k as f32 / packets as f32).rem_euclid(1.0);
                            let p = if up >= down { p } else { 1.0 - p };
                            let dot = pa + (pb - pa) * p;
                            graph_glow(&painter, dot, 1.6, flow_col, 2, strength);
                            painter.circle_filled(dot, 1.6, fade(flow_col, strength));
                        }
                    }
                }
                // Arrowhead just short of the target node (structure: parent → child).
                let dir = pb - pa;
                let len = dir.length();
                if len > 14.0 {
                    let d = dir / len;
                    let tip  = pb - d * 7.0;
                    let perp = egui::vec2(-d.y, d.x);
                    let tri = vec![
                        tip,
                        tip - d * 5.0 + perp * 3.0,
                        tip - d * 5.0 - perp * 3.0,
                    ];
                    painter.add(egui::Shape::convex_polygon(
                        tri, fade(flow_col, 0.7 * heat), egui::Stroke::NONE));
                }
            }
        }

        // ── Draw nodes + labels ────────────────────────────────────
        let show_ip_labels = zoom >= 1.25 || meta.values().filter(|m| m.kind == GKind::Ip).count() <= 40;
        for id in node_ids.iter() {
            let m  = &meta[id];
            let sp = sp_of(id);
            if !cull.contains(sp) { continue; }
            let mut r = radius_of(m);

            // Spawn scale-in: grow 0→1 over ~0.4s when a node first appears.
            let seen = self.graph_seen.get(id).copied().unwrap_or(now);
            let spawn = graph_smoothstep(((now - seen) / 0.4).clamp(0.0, 1.0) as f32);
            r *= 0.35 + 0.65 * spawn;
            if spawn < 1.0 { animating = true; }

            let heat = if m.kind == GKind::Home { 1.0 } else { graph_heat(now, m.last_seen) };
            let dim  = node_focus(id);
            let vis  = heat * dim;

            // Base fill: classification / kind colour, or the HEAT ramp for IPs.
            let (fill, label_col) = match m.kind {
                GKind::Home    => (egui::Color32::from_rgb(88, 210, 100), egui::Color32::from_rgb(120, 230, 130)),
                GKind::Process => (theme::COLOR_GOLD, theme::COLOR_GOLD_BRIGHT),
                GKind::Ip      => {
                    if color_heat {
                        let c = graph_heat_ramp(m.count as f32 / max_ip_count as f32);
                        (c, c)
                    } else {
                        let c = if m.routine { theme::COLOR_ROUTINE } else { theme::classification_color(m.cls) };
                        (c, c)
                    }
                }
                GKind::Country => (egui::Color32::from_rgb(70, 150, 175), egui::Color32::from_rgb(120, 200, 220)),
            };

            // Faux-bloom glow under HOME, foe IPs, and hot IP nodes (skip in lite).
            if !lite {
                if m.kind == GKind::Home {
                    graph_glow(&painter, sp, r, egui::Color32::from_rgb(88, 210, 100), 3, 1.0);
                } else if m.is_foe {
                    graph_glow(&painter, sp, r, theme::COLOR_FOE, 3, heat * dim);
                } else if m.kind == GKind::Ip && heat > 0.8 {
                    graph_glow(&painter, sp, r, fill, 2, (heat - 0.8) * 5.0 * dim);
                }
            }

            painter.circle_filled(sp, r, fade(fill, vis));

            // Threat rings (nested) + foe pulse.
            if m.kind == GKind::Ip {
                if m.is_foe {
                    // It pulses while bytes flow to it; idle, the ring holds bright.
                    let (u, d) = self.graph_rates.get(&graph_edge_key("", id));
                    let pulse = if etw_on && u + d >= 1.0 {
                        animating = true;
                        (t * GRAPH_PULSE_RATE).sin() * 0.5 + 0.5
                    } else { 1.0 };
                    painter.circle_stroke(sp, r + 2.0,
                        egui::Stroke::new(1.5_f32, fade(theme::COLOR_FOE, (0.5 + 0.5 * pulse) * dim)));
                }
                if m.honeypot {
                    painter.circle_stroke(sp, r + 4.5,
                        egui::Stroke::new(1.0_f32, fade(egui::Color32::from_rgb(220, 90, 200), 0.8 * dim)));
                }
                if m.policy {
                    painter.circle_stroke(sp, r + 7.0,
                        egui::Stroke::new(1.0_f32, fade(egui::Color32::from_rgb(90, 150, 235), 0.8 * dim)));
                }
            }
            if m.kind == GKind::Home {
                painter.circle_stroke(sp, r + 3.0, egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(60, 140, 70)));
            }

            let draw_label = match m.kind {
                GKind::Home | GKind::Process | GKind::Country => true,
                GKind::Ip => show_ip_labels && !lite,
            } && dim > 0.5; // don't clutter dimmed-out nodes with labels
            if draw_label {
                let text = if m.kind == GKind::Ip {
                    let cc = m.country.split(',').next().unwrap_or("").trim();
                    if cc.is_empty() { m.ip.clone() } else { format!("{}  {}", m.ip, cc) }
                } else {
                    m.label.clone()
                };
                painter.text(
                    sp + egui::vec2(0.0, r + 1.0),
                    egui::Align2::CENTER_TOP,
                    &text,
                    egui::FontId::monospace(if m.kind == GKind::Home { 8.0 } else { 7.0 }),
                    fade(label_col, (0.85 * vis).max(0.4)),
                );
            }
        }

        // ── Per-node interaction: focus, hover tooltip, IP click + menu ─
        let mut inspect: Option<(String, String, egui::Pos2)> = None;
        let mut action:  Option<TableAction> = None;
        let mut focus_click: Option<String> = None;
        let mut any_node_clicked = false;
        for id in node_ids.iter() {
            let m  = &meta[id];
            let sp = sp_of(id);
            if !cull.contains(sp) { continue; }
            let r  = radius_of(m);
            let hit = egui::Rect::from_center_size(sp, egui::vec2(r * 2.0 + 6.0, r * 2.0 + 6.0));
            let nid = egui::Id::new(("graph_node", id));
            let nresp = ui.interact(hit, nid, egui::Sense::click());

            if nresp.clicked() {
                any_node_clicked = true;
                focus_click = Some(id.clone()); // spotlight this node's neighbourhood
            }

            match m.kind {
                GKind::Ip => {
                    let host = match self.dns_cache.get(&m.ip) {
                        Some(h) if !h.is_empty() => format!("\n{}", h),
                        _ => String::new(),
                    };
                    // Char-safe truncation (byte slicing panics on multibyte ASN names).
                    let org = if m.org.chars().count() > 34 {
                        format!("{}\u{2026}", m.org.chars().take(33).collect::<String>())
                    } else { m.org.clone() };
                    let tip = format!(
                        "{}{}\n{} (PID {})  :{}\n{}\n{}  \u{2022} {} conn",
                        m.ip, host,
                        if m.process.is_empty() { "<unknown>" } else { &m.process },
                        m.pid, m.port,
                        if m.country.is_empty() { "\u{2014}" } else { &m.country },
                        if org.is_empty() { "no ASN".into() } else { org },
                        m.count,
                    );
                    nresp.clone().on_hover_text(
                        egui::RichText::new(tip).monospace().size(9.0)
                            .color(egui::Color32::from_rgb(195, 190, 150)),
                    );
                    let node_at = nresp.rect.center();
                    if nresp.clicked() {
                        inspect = Some((m.ip.clone(), m.process.clone(), node_at));
                    }
                    let ip = m.ip.clone();
                    let node_proc = m.process.clone();
                    nresp.context_menu(|ui| {
                        ui.label(egui::RichText::new(&ip).monospace().size(9.0).color(theme::COLOR_GOLD_BRIGHT));
                        ui.separator();
                        if ui.button("\u{2714} Mark Friend").clicked() { action = Some(TableAction::MarkFriend(ip.clone())); ui.close_menu(); }
                        if ui.button("\u{2716} Mark Foe").clicked()    { action = Some(TableAction::MarkFoe(ip.clone()));    ui.close_menu(); }
                        if ui.button("\u{1F6AB} Block IP").clicked()   { action = Some(TableAction::BlockIP(ip.clone()));    ui.close_menu(); }
                        if ui.button("\u{1F50D} Inspect").clicked()    { inspect = Some((ip.clone(), node_proc.clone(), node_at)); ui.close_menu(); }
                        if ui.button("\u{1F4CB} Copy IP").clicked()    { action = Some(TableAction::CopyIP(ip.clone()));     ui.close_menu(); }
                    });
                }
                _ => {
                    let tip = match m.kind {
                        GKind::Home    => "This machine (HOME)".to_string(),
                        GKind::Process => format!("{}\n{} active connection(s)", m.label, m.count),
                        GKind::Country => format!("{}\n{} endpoint(s)", m.country, m.count),
                        GKind::Ip      => String::new(),
                    };
                    nresp.on_hover_text(egui::RichText::new(tip).monospace().size(9.0)
                        .color(egui::Color32::from_rgb(180, 190, 160)));
                }
            }
        }
        // Apply click outcomes. A node click toggles focus; a background click clears it.
        if let Some(id) = focus_click {
            self.graph_focus = if self.graph_focus.as_deref() == Some(id.as_str()) { None } else { Some(id) };
        } else if resp.clicked() && !any_node_clicked {
            self.graph_focus = None;
        }
        if let Some((ip, p, at)) = inspect { self.open_inspect(ip, p, Some(at)); }
        if let Some(a) = action  { self.table.pending_actions.push(a); }

        // ── Overlay: legend / stats ────────────────────────────────
        let ip_count   = meta.values().filter(|m| m.kind == GKind::Ip).count();
        let proc_count = meta.values().filter(|m| m.kind == GKind::Process).count();
        let foe_count  = meta.values().filter(|m| m.kind == GKind::Ip && m.is_foe).count();
        painter.text(
            egui::pos2(rect.max.x - 5.0, rect.min.y + 3.0),
            egui::Align2::RIGHT_TOP,
            &format!("{} proc  \u{2022}  {} ip  \u{2022}  \u{25CF} {} foe{}",
                proc_count, ip_count, foe_count, if lite { "  \u{2022} LITE" } else { "" }),
            egui::FontId::monospace(7.5),
            egui::Color32::from_rgb(68, 62, 42),
        );
        if truncated > 0 {
            painter.text(
                egui::pos2(rect.max.x - 5.0, rect.min.y + 15.0),
                egui::Align2::RIGHT_TOP,
                &format!("(showing newest {} IPs, {} hidden)", MAX_NODES, truncated),
                egui::FontId::monospace(7.0),
                egui::Color32::from_rgb(120, 90, 50),
            );
        }
        if ip_count == 0 {
            painter.text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                "No external connections yet",
                egui::FontId::monospace(10.0),
                egui::Color32::from_rgb(55, 55, 40),
            );
        }
        let focus_hint = if self.graph_focus.is_some() { " \u{2502} click bg to clear focus" } else { "" };
        painter.text(
            egui::pos2(rect.min.x + 4.0, rect.max.y - 14.0),
            egui::Align2::LEFT_TOP,
            &format!("ZOOM {:.1}x  [scroll zoom \u{2502} drag pan/nodes \u{2502} click focus/inspect \u{2502} right-click actions{}]",
                self.graph.zoom, focus_hint),
            egui::FontId::monospace(7.5),
            egui::Color32::from_rgb(55, 65, 45),
        );

        // ── Overlay buttons: GEO grouping, HEAT color, FIT VIEW ────
        let group_rect = egui::Rect::from_min_size(
            egui::pos2(rect.min.x + 4.0, rect.min.y + 3.0), egui::vec2(96.0, 14.0),
        );
        ui.push_id("graph_group_btn", |ui| {
            let (txt, col) = if group_country {
                ("GEO: ON", egui::Color32::from_rgb(120, 200, 220))
            } else {
                ("GEO: OFF", egui::Color32::from_rgb(90, 100, 80))
            };
            if ui.put(group_rect, egui::Button::new(
                egui::RichText::new(txt).monospace().size(7.5).color(col))
                .fill(egui::Color32::from_rgba_unmultiplied(6, 14, 16, 200))
                .stroke(egui::Stroke::new(0.8_f32, egui::Color32::from_rgb(40, 66, 72))))
                .on_hover_text("Toggle country-tier clustering + cluster-hull islands (IP → country)")
                .clicked() {
                self.graph_group_country = !self.graph_group_country;
            }
        });
        let heat_rect = egui::Rect::from_min_size(
            egui::pos2(rect.min.x + 4.0, rect.min.y + 20.0), egui::vec2(96.0, 14.0),
        );
        ui.push_id("graph_heat_btn", |ui| {
            let (txt, col) = if color_heat {
                ("HEAT: ON", egui::Color32::from_rgb(230, 170, 90))
            } else {
                ("HEAT: OFF", egui::Color32::from_rgb(90, 100, 80))
            };
            if ui.put(heat_rect, egui::Button::new(
                egui::RichText::new(txt).monospace().size(7.5).color(col))
                .fill(egui::Color32::from_rgba_unmultiplied(16, 12, 6, 200))
                .stroke(egui::Stroke::new(0.8_f32, egui::Color32::from_rgb(72, 58, 40))))
                .on_hover_text("Colour IP nodes by connection volume (gray → yellow → red) instead of classification")
                .clicked() {
                self.graph_color_heat = !self.graph_color_heat;
            }
        });
        let fit_rect = egui::Rect::from_min_size(
            egui::pos2(rect.max.x - 66.0, rect.max.y - 16.0), egui::vec2(62.0, 13.0),
        );
        ui.push_id("graph_fit_btn", |ui| {
            if ui.put(fit_rect, egui::Button::new(
                egui::RichText::new("FIT VIEW").monospace().size(7.5)
                    .color(egui::Color32::from_rgb(80, 100, 70)))
                .fill(egui::Color32::from_rgba_unmultiplied(8, 14, 8, 200))
                .stroke(egui::Stroke::new(0.8_f32, egui::Color32::from_rgb(40, 70, 40))))
                .on_hover_text("Frame the whole graph in view")
                .clicked() {
                let (z, p) = graph_fit_view(&self.graph, rect);
                self.graph.zoom = z;
                self.graph.pan  = p;
            }
        });
        // Frames only while something moves: the layout relaxing, a node
        // appearing, bytes flowing (G8 Idle test). A still graph costs nothing.
        if animating { ui.ctx().request_repaint_after(std::time::Duration::from_millis(33)); }
    }
}

// ── eframe::App implementation ────────────────────

impl eframe::App for ThoughtSlayerApp {

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // No faster than the display refreshes (see utils::frame_cap).
        self.frame_cap.wait();
        let _frame_timer = crate::utils::perf::frame(); // TS_PERF=1 only
        if self.preview_storm { ctx.request_repaint(); }
        crate::utils::perf::note_causes(ctx);
        self.frame_count += 1;

        // Save window state every ~5 s, session state every ~30 s
        let now_time = ctx.input(|i| i.time);

        if now_time - self.last_state_save > 5.0 {
            self.save_window_state(ctx);
            self.last_state_save = now_time;
        }
        // Reliable ~30 s session autosave (crash-resilience safety net).
        if now_time - self.last_session_save > 30.0 {
            self.save_session_state();
            self.port_baseline.save_if_dirty(now_time);
            self.behavior.save_if_dirty(now_time);
            self.dns_prov.save_if_dirty(now_time);
            self.ledger.save_if_dirty(now_time);
            self.identity.save_if_dirty(now_time);
            self.netpath.save_if_dirty();
            self.freezer.save_if_dirty();
            self.firsts.save_if_dirty();
            self.tuning.save_if_dirty();
            self.remote_sessions.save_if_dirty();
            self.probation.save_if_dirty();
            self.door_usage.save_if_dirty();
            self.exfil.save_if_dirty(now_time);
            self.action_history.save_if_dirty();
            self.lan.save_if_dirty();
            self.last_session_save = now_time;
        }

        // LAN asset inventory: passive ARP/NDP neighbor poll every ~45 s.
        // One clock for both: `due` compares against the UNIX stamp `poll` records
        // (egui time here meant it fired once per session, then never again).
        let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)
            .unwrap_or_default().as_secs_f64();
        if self.lan.due(unix_now, 45.0) {
            for d in self.lan.poll(unix_now) {
                let what = if d.randomized { "randomized MAC".to_string() } else { d.vendor.clone() };
                let detail = format!("new LAN device {} ({}) \u{2014} {} \u{2014} unrecognized", d.ip, d.mac, what);
                self.firsts.note(FirstKind::Device, format!("dev|{}", d.mac),
                    format!("a new device joined your network: {} ({})", d.ip, what), unix_now);
                self.emit_signal(SecuritySignal::new(
                    unix_now, 0, "lan", Some(d.ip.clone()), SignalKind::NewLanDevice, 40, detail));
            }
            // First launch: the devices already here were learned, not reported.
            if let Some(n) = self.lan.take_first_learned() {
                self.alerts.push(format!(
                    "Learned the {} device{} already on your network (MONITOR \u{2192} DEVICES). From now on, a device that joins is reported.",
                    n, if n == 1 { "" } else { "s" }), AlertTag::Info);
            }
            // Roads-out (D2): does the router still answer from the same hardware?
            let findings = self.netpath.on_neighbors(self.lan.neighbors(), unix_now);
            self.raise_netpath(findings, unix_now);
        }
        self.process_netpath(unix_now);

        // Sample the connection rate once per second into a bounded ring so the
        // dashboard can draw a live traffic sparkline (the raw window is only 10 s).
        {
            let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)
                .unwrap_or_default().as_secs_f64();
            if unix_now - self.last_rate_sample >= 1.0 {
                let cutoff = unix_now - 10.0;
                while self.conn_rate_window.front().map_or(false, |&t| t < cutoff) {
                    self.conn_rate_window.pop_front();
                }
                self.rate_history.push_back(self.conn_rate_window.len() as f32 / 10.0);
                while self.rate_history.len() > 120 { self.rate_history.pop_front(); }
                self.last_rate_sample = unix_now;
            }
        }

        // ── Window close handling ──────────────────────────────────
        // The title-bar X button (ViewportCommand::Close) and the OS window
        // close both surface here as a close request.  We terminate the process
        // ourselves rather than letting the event loop unwind to on_exit,
        // because the tray icon can prevent winit from ever exiting the loop
        // (see perform_quit). The minimize-to-tray gesture is handled separately
        // below so it is never confused with a quit.
        if ctx.input(|i| i.viewport().close_requested()) {
            // Programs are frozen: ask before leaving them (A1) — never
            // silently release a frozen threat, never silently strand a program.
            if self.freezer.suspended_count() > 0 && !self.quit_confirmed {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                self.quit_prompt = true;
            } else {
                self.perform_quit(ctx); // diverges — process exits here
            }
        }

        // ── Tray events (Windows only) ─────────────────────────────
        #[cfg(target_os = "windows")]
        {
            // Minimize-to-tray: when the window gets minimized and a tray icon
            // exists, hide it into the tray instead of leaving a taskbar stub.
            if self.tray_icon.is_some()
                && !self.window_hidden
                && !self.quitting
                && ctx.input(|i| i.viewport().minimized == Some(true))
            {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                self.window_hidden = true;
            }

            // Poll tray icon click (left click = restore)
            if let Ok(event) = tray_icon::TrayIconEvent::receiver().try_recv() {
                use tray_icon::TrayIconEvent;
                match event {
                    TrayIconEvent::Click { .. } | TrayIconEvent::DoubleClick { .. } => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                        self.window_hidden = false;
                    }
                    _ => {}
                }
            }

            // Poll tray menu events
            if let Ok(event) = tray_icon::menu::MenuEvent::receiver().try_recv() {
                if Some(&event.id) == self.tray_show_id.as_ref() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    self.window_hidden = false;
                } else if Some(&event.id) == self.tray_quit_id.as_ref()
                    && self.freezer.suspended_count() > 0 && !self.quit_confirmed
                {
                    // Frozen programs: show the window and ask first (A1).
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    self.window_hidden = false;
                    self.quit_prompt = true;
                } else if Some(&event.id) == self.tray_quit_id.as_ref() {
                    // Real quit from the tray context menu. Terminate directly
                    // rather than routing through ViewportCommand::Close — on a
                    // hidden (minimized-to-tray) window that close request may
                    // never surface as close_requested, and the tray window can
                    // stop winit from exiting the loop anyway (see perform_quit).
                    self.perform_quit(ctx); // diverges — process exits here
                }
            }

            // Update tray tooltip foe count every ~2s
            if now_time - self.last_tray_tip >= 2.0 {
                self.last_tray_tip = now_time;
                self.update_tray_tooltip();
            }
        }

        // If window is hidden just keep processing data in background
        if self.window_hidden {
            self.process_sniffer();
            self.process_deception();
            self.process_etw();
            self.process_kernel();
            self.drain_firewall();
            self.drain_file_intel();
            self.drain_services(unix_now);
            self.drain_sideload(unix_now);
            self.process_dns_provenance();
            self.judge_lolbin_pending(unix_now);
            self.tick_remote_control(unix_now);
            self.drain_file_events(unix_now);
            self.drain_clipboard(unix_now);
            self.tick_capture(unix_now);
            self.tick_persist(unix_now);
            self.tick_probation(unix_now);
            self.tick_doors(unix_now);
            self.refresh_evidence(unix_now);
            // Periodic maintenance must keep running in the tray too — the
            // early return used to skip every prune (detectors, caches,
            // sparkline history) and let toasts/rDNS results pile up for as
            // long as the window stayed hidden.
            for (ip, host) in self.dns.drain() {
                self.dns_cache.insert(ip, host);
            }
            self.tick_sparklines(now_time);
            if now_time - self.last_resolver_prune >= 10.0 {
                self.last_resolver_prune = now_time;
                self.resolver.prune();
            }
            let unix_now = SystemTime::now().duration_since(UNIX_EPOCH)
                .unwrap_or_default().as_secs_f64();
            self.toasts.retain(|t| !t.is_expired(unix_now));
            ctx.request_repaint_after(HEARTBEAT);
            return;
        }
        // Visible: the heartbeat keeps clocks, countdowns and timers honest;
        // anything that moves asks for its own frames only while it moves,
        // and workers wake us when they have news (`utils::wake`).
        ctx.request_repaint_after(HEARTBEAT);

        // Process sniffer updates
        if self.preview_case && self.records.iter().any(|r| r.pid > 4 && !r.process_path.is_empty()) {
            self.preview_case = false;
            let mut counts: HashMap<String, usize> = HashMap::new();
            for r in self.records.iter().filter(|r| r.pid > 4 && !r.process_path.is_empty() && !r.key.remote_addr.is_empty()) {
                *counts.entry(r.process_name.clone()).or_default() += 1;
            }
            if let Some((name, _)) = counts.into_iter().max_by_key(|(_, n)| *n) {
                // Wait until its signatures are in (the report says what's known).
                if self.records.iter().any(|r| r.process_name == name && r.sig_pending) {
                    self.preview_case = true;
                } else {
                    let _ = self.write_case_file(&name, "Preview: case file written by the visual harness".to_string());
                }
            }
        }
        self.process_sniffer();

        // Active-deception tripwires (opt-in honeyports)
        self.process_deception();
        self.process_etw();
        self.process_kernel();
        // Results from the background firewall + file-verification workers.
        self.drain_firewall();
        self.drain_file_intel();
        self.drain_services(unix_now);
        self.drain_sideload(unix_now);
        self.process_dns_provenance();
        self.judge_lolbin_pending(unix_now);
        self.tick_remote_control(unix_now);
        self.drain_file_events(unix_now);
        self.drain_clipboard(unix_now);
        self.tick_capture(unix_now);
        self.tick_persist(unix_now);
        self.tick_probation(unix_now);
        self.tick_doors(unix_now);
        self.refresh_evidence(unix_now);
        // A settings store failed to parse and was moved aside — tell the user
        // (it used to happen silently, e.g. Zero-Trust policies just vanished).
        for (orig, bad) in crate::utils::fsx::take_quarantined() {
            let name = orig.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            self.alerts.push(format!(
                "{} could not be parsed \u{2014} moved aside to {} (defaults in use; fix and reload)",
                name, bad.display()), AlertTag::Warn);
            let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            self.push_toast(format!("\u{26A0} {} unreadable \u{2014} see ALERTS", name),
                egui::Color32::from_rgb(255, 200, 90), now);
        }

        // Reverse-DNS (F1) — merge completed lookups into the cache.
        for (ip, host) in self.dns.drain() {
            self.dns_cache.insert(ip, host);
        }

        // Blocklist auto-refresh (F3) — fire once if opted-in and stale.
        if self.auto_update_pending {
            self.auto_update_pending = false;
            self.alerts.push(
                "AUTO-UPDATE: blocklists are stale — refreshing from intel feeds...",
                AlertTag::Info,
            );
            self.start_blocklist_update();
        }

        // Poll blocklist background download
        self.poll_blocklist_update();

        // Sparkline tick (every 10 seconds)
        self.tick_sparklines(now_time);

        // Handle pending actions from previous frame
        self.handle_actions(ctx);

        // F2 — Action Center.
        if ctx.input(|i| i.key_pressed(egui::Key::F2)) { self.view = MainView::Actions; }
        // F1 — Field Guide from anywhere (even while typing); F1 again goes back.
        if ctx.input(|i| i.key_pressed(egui::Key::F1)) {
            if self.view == MainView::Guide { self.guide_back(); } else { self.open_guide(); }
        }

        // ── Global keyboard shortcuts (when no text field focused) ────
        let text_focused = ctx.memory(|m| m.focused().is_some());
        if !text_focused {
            // Tab — cycle bottom tabs
            let tab_hit = ctx.input_mut(|i| {
                i.consume_key(egui::Modifiers::NONE, egui::Key::Tab)
            });
            if tab_hit {
                self.bottom_tab = match self.bottom_tab {
                    BottomTab::Alerts    => BottomTab::Incidents,
                    BottomTab::Incidents => BottomTab::Log,
                    BottomTab::Log       => BottomTab::Map,
                    BottomTab::Map       => BottomTab::Graph,
                    BottomTab::Graph     => BottomTab::Timeline,
                    BottomTab::Timeline  => BottomTab::Devices,
                    BottomTab::Devices   => BottomTab::Policy,
                    BottomTab::Policy    => BottomTab::Exposure,
                    BottomTab::Exposure  => BottomTab::Alerts,
                };
            }
            // / — jump to search box
            let slash_hit = ctx.input(|i| i.key_pressed(egui::Key::Slash) && !i.modifiers.any());
            if slash_hit {
                ctx.memory_mut(|m| m.request_focus(egui::Id::new("conn_search")));
            }
        }

        // Decay signal meter periodically
        // Time-based (was every 3rd frame, so the decay speed depended on the
        // frame rate — which is now adaptive rather than pinned at vsync).
        // Applied once a second, not every frame: a continuous decay kept the
        // title-bar bars easing — and the app drawing — for as long as there
        // was any activity at all.
        if now_time - self.last_signal_decay >= 1.0 {
            let steps = ((now_time - self.last_signal_decay) / 0.05).floor();
            if steps >= 1.0 {
                for _ in 0..(steps as usize).min(40) { self.signal.decay(); }
                self.last_signal_decay = now_time;
            }
        }
        self.title_bar.set_signal(&self.signal.tail(5));

        // Prune process resolver cache periodically
        if now_time - self.last_resolver_prune >= 10.0 {
            self.last_resolver_prune = now_time;
            self.resolver.prune();
        }

        // Boot animation overlay (first-run reveal) — render it and skip the
        // rest of the frame until it completes.
        if !self.boot.is_done() {
            egui::CentralPanel::default()
                .frame(egui::Frame::default().fill(egui::Color32::BLACK))
                .show(ctx, |ui| {
                    self.boot.show(ctx, ui);
                });
            ctx.request_repaint();
            return;
        }

        // ── Window chrome: title bar + elevation warning ────────────
        egui::TopBottomPanel::top("title_bar")
            .frame(egui::Frame::default().fill(egui::Color32::from_rgb(6, 6, 6)))
            .show(ctx, |ui| {
                self.title_bar.show(ui, ctx);
            });

        // P1: a live remote-control session nobody vouched for — above
        // everything else, in plain words.
        self.show_remote_banner(ctx);
        self.show_clip_banner(ctx);

        let mut restart_elevated = false;
        if !self.is_elevated {
            egui::TopBottomPanel::top("elevation_warning")
                .frame(egui::Frame::default()
                    .fill(egui::Color32::from_rgb(40, 30, 8))
                    .inner_margin(egui::Margin::symmetric(8.0, 3.0)))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(egui::RichText::new(
                            "\u{26A0} NOT ELEVATED \u{2014} firewall, kick and network jails are off, and some programs can't be named.")
                            .monospace().size(9.5).color(egui::Color32::from_rgb(255, 190, 80)));
                        // One gesture from the problem to its fix (Useful).
                        if ui.add(egui::Button::new(egui::RichText::new("RESTART AS ADMINISTRATOR").monospace().size(9.0)
                            .color(egui::Color32::from_rgb(20, 16, 6))).fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 16.0)))
                            .on_hover_text("Asks Windows for Administrator (the usual prompt), starts ThoughtSlayer again with full protection, and closes this copy after saving. Nothing changes if you decline.")
                            .clicked()
                        {
                            restart_elevated = true;
                        }
                        if let Some(note) = &self.elevate_note {
                            ui.label(egui::RichText::new(note).monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
                        }
                    });
                });
        }

        if restart_elevated || std::mem::take(&mut self.pending_elevate) { self.restart_elevated(ctx); }

        egui::TopBottomPanel::top("toolbar")
            .frame(egui::Frame::default()
                .fill(egui::Color32::from_rgb(8, 8, 8))
                .inner_margin(egui::Margin::symmetric(8.0, 4.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Top-level view switch: DASHBOARD hub / live MONITOR / full-window MAP.
                    ui.spacing_mut().item_spacing.x = 2.0;
                    // ACTIONS badge: open cases, red when any is serious.
                    let ac_badge = {
                        let cases = self.action_cases();
                        let open: Vec<&Case> = cases.iter().filter(|c| !self.dismissals.hides(c)).collect();
                        let serious = open.iter().any(|c| c.concern >= field_guide::Concern::High);
                        (!open.is_empty()).then(|| (open.len().to_string(),
                            if serious { theme::SEV_CRITICAL } else { egui::Color32::from_rgb(150, 140, 100) }))
                    };
                    for (v, label, tip) in [
                        (MainView::Dashboard, "\u{25C9} DASHBOARD", "Full-window command hub"),
                        (MainView::Monitor,   "\u{25A6} MONITOR",   "Live connection table + tabs"),
                        (MainView::Map,       "\u{25CE} MAP",       "Full-window live geo map"),
                        (MainView::Guide,     "\u{25C8} GUIDE",     "Field Guide \u{2014} what everything on screen means, in plain words (F1)"),
                        (MainView::Actions,   "\u{25A3} ACTIONS",   "Action Center \u{2014} what needs you, and what you can do about it (F2)"),
                    ] {
                        let badge = if v == MainView::Actions { ac_badge.clone() } else { None };
                        if theme::tab_button(ui, self.view == v, label, badge)
                            .on_hover_text(tip).clicked() {
                            if v == MainView::Guide && self.view != MainView::Guide { self.open_guide(); }
                            else { self.view = v; }
                        }
                    }
                    ui.spacing_mut().item_spacing.x = 8.0;
                    ui.separator();

                    // Table controls act only on the MONITOR table: shown there
                    // only (on other pages they were dead pixels that pushed the
                    // live counters under the right-hand buttons). The search box
                    // gives up width first when the window is narrow.
                    if self.view == MainView::Monitor {
                        let search_w = (ui.available_width() - 820.0).clamp(90.0, 180.0);
                        // Filter combo
                        let current_label = self.table.filter.label();
                        egui::ComboBox::from_id_source("filter_combo")
                            .selected_text(egui::RichText::new(current_label).monospace().size(theme::FS_SM))
                            .width(100.0)
                            .show_ui(ui, |ui: &mut egui::Ui| {
                                for mode in [
                                    FilterMode::All,
                                    FilterMode::FriendsOnly,
                                    FilterMode::FoesOnly,
                                    FilterMode::UnknownOnly,
                                    FilterMode::IntelHits,
                                    FilterMode::PolicyViolations,
                                    FilterMode::Unexplained,
                                    FilterMode::Routine,
                                ] {
                                    ui.selectable_value(&mut self.table.filter, mode, mode.label());
                                }
                            });

                        ui.separator();

                        // PRESET combo (F9) — apply or save filter+search combos
                        egui::ComboBox::from_id_source("preset_combo")
                            .selected_text(egui::RichText::new("PRESET").monospace().size(theme::FS_SM))
                            .width(90.0)
                            .show_ui(ui, |ui: &mut egui::Ui| {
                                let mut apply: Option<usize> = None;
                                let mut delete: Option<usize> = None;
                                for (i, p) in self.filter_presets.iter().enumerate() {
                                    ui.horizontal(|ui| {
                                        if ui.selectable_label(false,
                                            egui::RichText::new(&p.name).monospace().size(10.0)
                                        ).clicked() {
                                            apply = Some(i);
                                        }
                                        if ui.small_button("\u{00D7}").clicked() {
                                            delete = Some(i);
                                        }
                                    });
                                }
                                if !self.filter_presets.is_empty() {
                                    ui.separator();
                                }
                                if ui.selectable_label(false,
                                    egui::RichText::new("+ Save current")
                                        .monospace().size(10.0)
                                        .color(theme::P_PHOSPHOR)
                                ).clicked() {
                                    self.preset_save_dialog = Some(String::new());
                                }
                                if let Some(i) = apply {
                                    let p = &self.filter_presets[i];
                                    self.table.filter = FilterMode::from_tag(&p.filter_mode);
                                    self.table.search = p.search.clone();
                                }
                                if let Some(i) = delete {
                                    self.filter_presets.remove(i);
                                    self.save_filter_presets();
                                }
                            });

                        ui.separator();

                        // GROUP toggle: one row per program (lit) or per connection.
                        let on = self.table.grouping;
                        let group_color = if on { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT_DIM };
                        if ui.add(egui::Button::new(
                            egui::RichText::new("GROUP")
                                .color(group_color).monospace().size(10.0),
                        ).fill(if on { egui::Color32::from_rgb(28, 24, 12) } else { egui::Color32::from_rgb(15, 15, 15) })
                        .stroke(egui::Stroke::new(1.0_f32, if on { egui::Color32::from_rgb(110, 95, 45) }
                                                           else { egui::Color32::from_rgb(50, 45, 30) })))
                        .on_hover_text(if on {
                            "Grouped by program: one header per program with its connections under it. \
                             Programs where nothing needs a look fold automatically; click a header (or \u{2190}/\u{2192}) \
                             to fold or unfold. Similar names from the same install folder fold together. \
                             Click for one row per connection."
                        } else {
                            "One row per connection. Click to group by program."
                        })
                        .clicked() {
                            self.table.grouping = !on;
                        }

                        ui.separator();

                        // Search
                        // (No "SEARCH:" label — the hint text says what the box is.)
                        ui.add(
                            egui::TextEdit::singleline(&mut self.table.search)
                                .id(egui::Id::new("conn_search"))
                                .desired_width(search_w)
                                .hint_text(theme::hint("search ip / process / geo  ( / )"))
                                .font(egui::FontId::monospace(11.0))
                        ).on_hover_text("Filter connections by IP, process name, state, or geo location");

                        ui.separator();

                    }

                    // Connection counts — TCP (active) and UDP endpoints separately.
                    let active = self.records.iter()
                        .filter(|r| r.key.protocol != "UDP"
                            && r.state != "CLOSED" && r.state != "TIME_WAIT")
                        .count();
                    let udp = self.records.iter()
                        .filter(|r| r.key.protocol == "UDP" && r.state != "CLOSED")
                        .count();
                    // Fit the status items in what's left beside the right-hand
                    // buttons (~290 px) — never overlap. When narrow, drop TOTAL,
                    // then UDP, ACTIVE, SOAR and DECOY (both switches are also on
                    // the DASHBOARD's DEFENSES card).
                    let text_w = |t: &str| ui.fonts(|f| f.layout_no_wrap(t.to_string(),
                        egui::FontId::monospace(10.0), egui::Color32::WHITE).size().x) + 8.0;
                    let active_txt = format!("ACTIVE: {}", active);
                    let udp_txt = format!("UDP: {}", udp);
                    let total_txt = format!("TOTAL: {}", self.total_seen);
                    let room = ui.available_width() - 290.0;
                    // [active, udp, total, decoy, soar] — shown flags + widths.
                    let widths = [text_w(&active_txt), text_w(&udp_txt), text_w(&total_txt),
                                  text_w("DECOY: 00"), text_w("SOAR: 00")];
                    let mut shown = [true, udp > 0, true, true, true];
                    for drop in [2usize, 1, 0, 4, 3] {
                        let need: f32 = (0..5).filter(|&i| shown[i]).map(|i| widths[i]).sum();
                        if need <= room { break; }
                        shown[drop] = false;
                    }
                    let [show_active, show_udp, show_total, show_decoy, show_soar] = shown;
                    if show_active {
                        ui.label(
                            egui::RichText::new(active_txt)
                                .color(theme::P_PHOSPHOR)
                                .monospace().size(10.0)
                        ).on_hover_text("Active TCP connections");
                    }

                    if show_udp {
                        ui.label(
                            egui::RichText::new(udp_txt)
                                .color(egui::Color32::from_rgb(120, 170, 200))
                                .monospace().size(10.0)
                        ).on_hover_text("UDP endpoints (connectionless — local bind + process only)");
                    }

                    if show_total {
                        ui.label(
                            egui::RichText::new(total_txt)
                                .color(theme::COLOR_TEXT_DIM)
                                .monospace().size(10.0)
                        ).on_hover_text("Connections seen since the log began");
                    }

                    // Active deception — click to arm/disarm honeyport tripwires.
                    if show_decoy {
                        let decoy_armed = self.deception.is_enabled();
                        let (decoy_txt, decoy_col) = if decoy_armed {
                            (format!("DECOY: {}", self.deception.bound_ports().len()),
                             egui::Color32::from_rgb(255, 140, 200))
                        } else {
                            ("DECOY: off".to_string(), theme::COLOR_TEXT_DIM)
                        };
                        let decoy_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(decoy_txt).color(decoy_col).monospace().size(10.0),
                            ).sense(egui::Sense::click()),
                        ).on_hover_text(
                            "Active-deception honeyports: fake listening ports nothing legitimate ever \
                             touches.\nClick to arm/disarm. Any inbound hit is a high-confidence tripwire.",
                        );
                        if decoy_resp.clicked() {
                            self.toggle_deception();
                        }
                    }

                    // SOAR — click to arm/disarm the response-playbook kill-switch.
                    if show_soar {
                        let soar_armed = self.playbook.is_armed();
                        let (soar_txt, soar_col) = if soar_armed {
                            (format!("SOAR: {}", self.playbook.enabled_count()),
                             egui::Color32::from_rgb(120, 200, 160))
                        } else {
                            ("SOAR: off".to_string(), theme::COLOR_TEXT_DIM)
                        };
                        let soar_resp = ui.add(
                            egui::Label::new(
                                egui::RichText::new(soar_txt).color(soar_col).monospace().size(10.0),
                            ).sense(egui::Sense::click()),
                        ).on_hover_text(
                            "SOAR-lite response playbooks (global kill-switch). Playbooks default to \
                             dry-run \u{2014} edit data/playbooks.json to enable real blocking/killing.\n\
                             Click to arm/disarm.",
                        );
                        if soar_resp.clicked() {
                            self.toggle_soar();
                        }
                    }

                    // Right-aligned reload intel button
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(egui::Button::new(
                            egui::RichText::new("RELOAD INTEL").color(theme::COLOR_TEXT_DIM).monospace().size(10.0),
                        ).fill(egui::Color32::from_rgb(15, 15, 15))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(50, 45, 30))))
                        .on_hover_text("Reload threat intel blocklists, process policies, and honeypot config from disk")
                        .clicked() {
                            self.reload_intel();
                        }

                        ui.separator();

                        if ui.add(egui::Button::new(
                            egui::RichText::new("EXPORT").color(theme::COLOR_TEXT_DIM).monospace().size(10.0),
                        ).fill(egui::Color32::from_rgb(15, 15, 15))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(50, 45, 30))))
                        .on_hover_text("Export current filtered connections to CSV in the data directory")
                        .clicked() {
                            self.export_connections_csv();
                        }

                        ui.separator();

                        let updating = self.blocklist_rx.is_some();
                        let upd_label = if updating { "UPDATING..." } else { "UPDATE LISTS" };
                        let upd_color = if updating { theme::P_PHOSPHOR } else { theme::COLOR_TEXT_DIM };
                        if ui.add(egui::Button::new(
                            egui::RichText::new(upd_label).color(upd_color).monospace().size(10.0),
                        ).fill(egui::Color32::from_rgb(15, 15, 15))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(50, 45, 30))))
                        .on_hover_text("Download threat intelligence blocklists from free public sources (Firehol, Abuse.ch, Spamhaus DROP, ipsum, Tor exits) — opt-in only, never automatic")
                        .clicked() {
                            if !updating {
                                self.start_blocklist_update();
                            }
                        }
                    });
                });
            });

        // Status bar (bottom panel)
        egui::TopBottomPanel::bottom("status_bar")
            .frame(egui::Frame::default()
                .fill(egui::Color32::from_rgb(6, 6, 6))
                .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(30, 30, 30)))
                .inner_margin(egui::Margin::symmetric(8.0, 3.0)))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    // Signal meter
                    self.signal.show(ui);

                    ui.separator();

                    // P4: who is using the microphone / camera right now (only while it happens).
                    for (cap, users) in [crate::core::capture_watch::Capability::Microphone, crate::core::capture_watch::Capability::Camera]
                        .map(|c| (c, self.capture_now.iter().chain(&self.preview_capture).filter(|u| u.cap == c).map(|u| u.display()).collect::<Vec<_>>()))
                    {
                        if users.is_empty() { continue; }
                        let text = format!("\u{25CF} {} {}", cap.tag(), users.join(", "));
                        ui.label(egui::RichText::new(text).monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM)
                            .background_color(theme::HAZARD_DARK))
                            .on_hover_text(format!("In use right now: the {} ({}). Windows' own record of camera and microphone use \u{2014} \
                                ThoughtSlayer only raises LISTENING if a program uses it hidden, untouched and while sending data.",
                                cap.label(), users.join(", ")));
                        ui.separator();
                    }

                    // Sniffer poll mode
                    let mode = if self.sniffer.is_burst_mode() { "BURST" } else { "NORMAL" };
                    ui.label(
                        egui::RichText::new(format!("POLL:{}", mode))
                            .color(theme::COLOR_TEXT_DIM)
                            .monospace().size(9.0)
                    ).on_hover_text("Sniffer poll mode \u{2014} BURST: rapid polling during high activity, NORMAL: standard interval");

                    ui.separator();

                    // Session uptime
                    let up_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs_f64() - self.session_start;
                    let up_h = (up_secs / 3600.0) as u64;
                    let up_m = ((up_secs % 3600.0) / 60.0) as u64;
                    let up_s = (up_secs % 60.0) as u64;
                    ui.label(
                        egui::RichText::new(format!("UP:{:02}:{:02}:{:02}", up_h, up_m, up_s))
                            .color(theme::COLOR_TEXT_DIM)
                            .monospace().size(9.0)
                    ).on_hover_text("Session uptime since ThoughtSlayer started");

                    // Connection rate (rolling 10-second window)
                    // conn_rate_window holds UNIX timestamps (see process_sniffer).
                    let rate_cutoff = SystemTime::now().duration_since(UNIX_EPOCH)
                        .unwrap_or_default().as_secs_f64() - 10.0;
                    while self.conn_rate_window.front().map_or(false, |&t| t < rate_cutoff) {
                        self.conn_rate_window.pop_front();
                    }
                    let rate = self.conn_rate_window.len() as f64 / 10.0;
                    let rate_color = if rate >= 5.0 {
                        egui::Color32::from_rgb(230, 80, 80)   // high — possible scan/flood
                    } else if rate >= 1.0 {
                        theme::P_PHOSPHOR
                    } else {
                        theme::COLOR_TEXT_DIM
                    };
                    ui.label(
                        egui::RichText::new(format!("RATE:{:.1}/s", rate))
                            .color(rate_color)
                            .monospace().size(9.0)
                    ).on_hover_text("New connections per second (rolling 10-second average). High values may indicate a scan or flood.");

                    ui.separator();

                    // Classification chip helper: active = inverted colors, inactive = normal
                    let friends  = self.records.iter().filter(|r| r.classification == Classification::Friend).count();
                    let foes     = self.records.iter().filter(|r| r.classification == Classification::Foe).count();
                    let unknowns = self.records.iter().filter(|r| r.classification == Classification::Unknown).count();
                    let blocked  = self.records.iter().filter(|r| r.blocked).count();
                    let intel_n  = self.records.iter().filter(|r| r.intel_hit).count();
                    let pol_n    = self.records.iter().filter(|r| r.policy_violation).count();

                    // Chip: (label, count, accent_color, FilterMode)
                    type CM = crate::ui::connection_table::FilterMode;
                    let chips: &[(&str, usize, egui::Color32, CM)] = &[
                        ("F", friends,  theme::COLOR_FRIEND,  CM::FriendsOnly),
                        ("X", foes,     theme::COLOR_FOE,     CM::FoesOnly),
                        ("?", unknowns, theme::COLOR_UNKNOWN, CM::UnknownOnly),
                    ];
                    for &(lbl, n, accent, fmode) in chips {
                        let active = self.table.filter == fmode;
                        let (text_c, bg_c, stroke_c) = if active {
                            (egui::Color32::from_rgb(8, 8, 6), accent,
                             egui::Stroke::new(1.0_f32, accent))
                        } else {
                            (accent, egui::Color32::from_rgb(10, 10, 8),
                             egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(40, 38, 28)))
                        };
                        let chip = ui.add(
                            egui::Button::new(
                                egui::RichText::new(format!("{}:{}", lbl, n))
                                    .color(text_c).monospace().size(9.0),
                            ).fill(bg_c).stroke(stroke_c)
                        );
                        if chip.clicked() {
                            self.table.filter = if active { CM::All } else { fmode };
                        }
                        chip.on_hover_text(match fmode {
                            CM::FriendsOnly => format!("{} FRIEND connections — click to filter", n),
                            CM::FoesOnly    => format!("{} FOE connections — click to filter", n),
                            CM::UnknownOnly => format!("{} UNKNOWN connections — click to filter", n),
                            _ => String::new(),
                        });
                    }

                    // INTEL / POLICY filter chips — rendered separately from the
                    // F/X/? set because they only act as filters when hits exist.
                    for &(lbl, n, accent, fmode) in &[
                        ("!", intel_n, theme::COLOR_FOE,  CM::IntelHits),
                        ("P", pol_n,   theme::COLOR_GOLD, CM::PolicyViolations),
                    ] {
                        if n == 0 { continue; }
                        let active = self.table.filter == fmode;
                        let (text_c, bg_c, stroke_c) = if active {
                            (egui::Color32::from_rgb(8, 8, 6), accent,
                             egui::Stroke::new(1.0_f32, accent))
                        } else {
                            (accent, egui::Color32::from_rgb(10, 10, 8),
                             egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(40, 38, 28)))
                        };
                        let chip = ui.add(
                            egui::Button::new(
                                egui::RichText::new(format!("{}:{}", lbl, n))
                                    .color(text_c).monospace().size(9.0),
                            ).fill(bg_c).stroke(stroke_c)
                        );
                        if chip.clicked() {
                            self.table.filter = if active { CM::All } else { fmode };
                        }
                        chip.on_hover_text(match fmode {
                            CM::IntelHits        => format!("{} INTEL-flagged connections — click to filter", n),
                            CM::PolicyViolations => format!("{} POLICY-violation connections — click to filter", n),
                            _ => String::new(),
                        });
                    }

                    if blocked > 0 {
                        ui.label(
                            egui::RichText::new(format!("BLK:{}", blocked))
                                .color(egui::Color32::from_rgb(200, 80, 80))
                                .monospace().size(9.0)
                        ).on_hover_text(format!("{} IP addresses currently blocked by firewall rules", blocked));
                    }
                    // Log count (right-aligned)
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            egui::RichText::new(format!("LOG:{}", self.conn_log.len()))
                                .color(theme::COLOR_TEXT_DIM)
                                .monospace().size(9.0)
                        );
                    });
                });
            });

        // Bottom tabs panel — only in MONITOR view (the DASHBOARD hub takes over the
        // whole central area). Height is SELF-MANAGED via `bottom_panel_h` and a
        // custom drag grip, so the divider stays exactly where the user puts it on
        // every tab. (egui's built-in `resizable` panel height did not persist
        // reliably across tabs whose content fills differently.)
        if self.view == MainView::Monitor {
        let screen_h = ctx.screen_rect().height();
        // Leave the connection table at least ~150px (chrome above + status
        // bar ≈ 180px); the old 80%-of-screen cap could squeeze it to a header.
        let max_panel_h = (screen_h - 330.0).min(screen_h * 0.80).max(120.0);
        self.bottom_panel_h = self.bottom_panel_h.clamp(90.0, max_panel_h);
        let panel_h = self.bottom_panel_h;
        egui::TopBottomPanel::bottom("bottom_tabs_v3")
            .resizable(false)
            .exact_height(panel_h)
            .frame(egui::Frame::default()
                .fill(egui::Color32::from_rgb(4, 4, 4))
                .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(40, 38, 28)))
                // 10px sides so content clears the 3px hazard-tape border.
                .inner_margin(egui::Margin { left: 10.0, right: 10.0, top: 2.0, bottom: 6.0 }))
            .show(ctx, |ui| {
                // ── Draggable divider grip along the top edge ──
                let (grip_rect, grip) = ui.allocate_exact_size(
                    egui::vec2(ui.available_width(), 6.0), egui::Sense::drag());
                if grip.hovered() || grip.dragged() {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::ResizeVertical);
                }
                if grip.dragged() {
                    // Dragging up (negative dy) grows the panel; clamp to bounds.
                    self.bottom_panel_h =
                        (self.bottom_panel_h - grip.drag_delta().y).clamp(90.0, max_panel_h);
                }
                let grip_col = if grip.hovered() || grip.dragged() {
                    theme::COLOR_GOLD_BRIGHT
                } else {
                    egui::Color32::from_rgb(70, 62, 40)
                };
                let gx = grip_rect.center().x;
                let gy = grip_rect.center().y;
                ui.painter().hline(gx - 26.0..=gx + 26.0, gy, egui::Stroke::new(2.0_f32, grip_col));

                // Tab strip — shared tab style (gold underline + count badges).
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 2.0;
                    let dim_badge = egui::Color32::from_rgb(150, 140, 100);
                    let red = egui::Color32::from_rgb(255, 95, 95);
                    let inc_n  = self.correlation.len();
                    let inc_ms = self.correlation.multistage_count();
                    let alerts_n = self.alerts.count();
                    let (pol_n, enf_n) = self.tracker.process_policy.as_ref()
                        .map(|e| (e.policy_count(), e.enforce_count())).unwrap_or((0, 0));
                    let (doors_open, doors_wide) = {
                        let (d, _) = self.exposure_doors();
                        (d.iter().filter(|x| x.reach.open_to_others()).count(),
                         d.iter().filter(|x| x.reach <= crate::core::exposure::Reach::Everywhere).count())
                    };
                    let tabs: [(BottomTab, &str, Option<(String, egui::Color32)>, &str); 9] = [
                        (BottomTab::Alerts, "ALERTS",
                            Some((alerts_n.to_string(), dim_badge)), "Alert feed + firewall rule viewer"),
                        (BottomTab::Incidents, "INCIDENTS",
                            Some(if inc_ms > 0 { (format!("{} \u{26A0}{}", inc_n, inc_ms), red) }
                                 else { (inc_n.to_string(), dim_badge) }),
                            "Correlated ATT&CK kill-chains (red = multi-stage)"),
                        (BottomTab::Log, "LOG",
                            Some((self.conn_log.len().to_string(), dim_badge)), "Connection history"),
                        (BottomTab::Map, "MAP", None, "Live geo map (also available full-window: MAP view)"),
                        (BottomTab::Graph, "GRAPH", None, "Process \u{2194} IP \u{2194} country graph"),
                        (BottomTab::Timeline, "TIMELINE", None, "Per-process first/last-seen timeline"),
                        (BottomTab::Devices, "DEVICES",
                            Some((self.lan.len().to_string(), dim_badge)), "Passive LAN asset inventory"),
                        (BottomTab::Policy, "POLICY",
                            Some(if enf_n > 0 { (format!("{} \u{1F6E1}{}", pol_n, enf_n), egui::Color32::from_rgb(120, 210, 150)) }
                                 else { (pol_n.to_string(), dim_badge) }),
                            "Zero-Trust per-app egress policies \u{2014} learn, allow, enforce"),
                        (BottomTab::Exposure, "EXPOSURE",
                            Some((doors_open.to_string(), if doors_wide > 0 { theme::SEV_MEDIUM } else { dim_badge })),
                            "Open ports on this PC \u{2014} what other devices could reach, and how far"),
                    ];
                    for (tab, label, badge, tip) in tabs {
                        if theme::tab_button(ui, self.bottom_tab == tab, label, badge)
                            .on_hover_text(tip).clicked() {
                            self.bottom_tab = tab;
                        }
                    }
                    ui.spacing_mut().item_spacing.x = 8.0;

                    if matches!(self.bottom_tab, BottomTab::Alerts | BottomTab::Log | BottomTab::Incidents) {
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(egui::Button::new(
                                egui::RichText::new("CLEAR")
                                    .color(egui::Color32::from_rgb(220, 65, 65)).monospace().size(10.0),
                            ).fill(egui::Color32::from_rgb(35, 12, 12))
                            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(120, 40, 40))))
                            .clicked() {
                                self.confirm_clear = true;
                            }
                        });
                    }
                });

                ui.separator();

                // ── Tab content ─────────────────────────────────────
                match self.bottom_tab {
                    BottomTab::Alerts => {
                        let now_fw = SystemTime::now().duration_since(UNIX_EPOCH)
                            .unwrap_or_default().as_secs_f64();
                        self.drain_blocked_rules();
                        self.refresh_blocked_rules(now_fw, false);

                        // Firewall rule viewer (F6): the unique IPs currently blocked
                        // by ThoughtSlayer's own netsh rules, each with an unblock
                        // button. Parsed out of the rule names via rule_name_to_ip.
                        // ip → (machine-wide?, per-app exe names)
                        let blocked_ips: Vec<(String, bool, Vec<String>)> = {
                            let mut m: std::collections::BTreeMap<String, (bool, Vec<String>)> =
                                std::collections::BTreeMap::new();
                            for rule in &self.blocked_rules {
                                if let Some((ip, app)) = crate::core::firewall::parse_rule_name(rule) {
                                    let e = m.entry(ip).or_insert((false, Vec::new()));
                                    match app {
                                        Some(a) => if !e.1.contains(&a) { e.1.push(a) },
                                        None => e.0 = true,
                                    }
                                }
                            }
                            m.into_iter().map(|(ip, (all, apps))| (ip, all, apps)).collect()
                        };
                        // Doors closed from EXPOSURE (ThoughtSlayer_close_… rules).
                        let mut doors_closed: Vec<(crate::core::door_fix::Target, Vec<crate::core::door_fix::Scope>)> =
                            crate::core::door_fix::closed(&self.blocked_rules).into_iter()
                                .filter_map(|(k, s)| crate::core::door_fix::Target::from_key(&k).map(|t| (t, s)))
                                .collect();
                        doors_closed.sort_by(|a, b| a.0.name.cmp(&b.0.name));
                        if !blocked_ips.is_empty() || !doors_closed.is_empty() {
                            let mut unblock: Option<String> = None;
                            let mut reopen: Option<Action> = None;
                            let mut clear_all = false;
                            let title = match (blocked_ips.len(), doors_closed.len()) {
                                (n, 0) => format!("\u{1F6AB} FIREWALL \u{2014} {} blocked IP(s)", n),
                                (0, m) => format!("\u{1F6AB} FIREWALL \u{2014} {} closed door(s)", m),
                                (n, m) => format!("\u{1F6AB} FIREWALL \u{2014} {} blocked IP(s) \u{00B7} {} closed door(s)", n, m),
                            };
                            egui::CollapsingHeader::new(
                                egui::RichText::new(title)
                                    .monospace().size(10.0).color(egui::Color32::from_rgb(210, 120, 90)))
                                .id_source("fw_blocked_rules")
                                .default_open(false)
                                .show(ui, |ui| {
                                    for (t, scopes) in &doors_closed {
                                        for scope in scopes {
                                            ui.horizontal(|ui| {
                                                if ui.small_button(egui::RichText::new("reopen").size(8.5)).clicked() {
                                                    reopen = Some(Action::OpenDoor { target: t.clone(), scope: *scope });
                                                }
                                                ui.label(egui::RichText::new(format!("\u{1F6E1} {}", t.name)).monospace().size(9.5)
                                                    .color(theme::COLOR_TEXT));
                                                ui.label(egui::RichText::new(format!("closed {} \u{2014} inbound {}", scope.label(), t.ports_text()))
                                                    .monospace().size(9.0).color(theme::COLOR_TEXT_DIM));
                                            });
                                        }
                                    }
                                    for (ip, all, apps) in &blocked_ips {
                                        ui.horizontal(|ui| {
                                            if ui.small_button(egui::RichText::new("unblock").size(8.5)).clicked() {
                                                unblock = Some(ip.clone());
                                            }
                                            ui.label(egui::RichText::new(ip).monospace().size(9.5)
                                                .color(theme::COLOR_TEXT));
                                            let scope = match (*all, apps.is_empty()) {
                                                (true, true) => "all apps".to_string(),
                                                (true, false) => format!("all apps + per-app: {}", apps.join(", ")),
                                                (false, _) => format!("per-app: {}", apps.join(", ")),
                                            };
                                            ui.label(egui::RichText::new(scope).monospace().size(9.0)
                                                .color(theme::COLOR_TEXT_DIM));
                                        });
                                    }
                                    ui.add_space(4.0);
                                    if ui.small_button(egui::RichText::new("remove ALL ThoughtSlayer rules\u{2026}")
                                        .size(8.5).color(egui::Color32::from_rgb(230, 110, 90))).clicked() {
                                        clear_all = true;
                                    }
                                });
                            if let Some(ip) = unblock {
                                // Runs on the FirewallWorker; drain_firewall clears
                                // [B], alerts and force-refreshes this list.
                                self.fw_worker.submit(FwOp::Unblock, &ip, FwOrigin::RuleViewer);
                            }
                            // Through the action path: recorded in HISTORY, undoable.
                            if let Some(a) = reopen { self.run_action(a); }
                            if clear_all { self.fw_clear_all_confirm = true; }
                            ui.separator();
                        }

                        let actions = self.alerts.show(ui);
                        for action in actions {
                            match action {
                                AlertAction::ClearAll        => self.alerts.clear(),
                                AlertAction::ClearEntry(i)   => self.alerts.remove_entry(i),
                                AlertAction::CopyMessage(m)  => ui.ctx().copy_text(m),
                                AlertAction::CopyIp(ip)      => ui.ctx().copy_text(ip),
                                AlertAction::MarkFriend(ip)  => self.reclassify_ip(&ip, Classification::Friend),
                                AlertAction::MarkFoe(ip)     => self.reclassify_ip(&ip, Classification::Foe),
                                AlertAction::FilterProcess(p) => self.table.search = p,
                                AlertAction::Explain(id)      => self.explain(id),
                            }
                        }
                    }
                    BottomTab::Incidents => self.show_incidents_tab(ui),
                    BottomTab::Log       => self.show_log_tab(ui),
                    BottomTab::Map       => self.show_map_tab(ui),
                    BottomTab::Graph     => self.show_graph_tab(ui),
                    BottomTab::Timeline  => self.show_timeline_tab(ui),
                    BottomTab::Devices   => self.show_devices_tab(ui),
                    BottomTab::Policy    => self.show_policy_tab(ui),
                    BottomTab::Exposure  => self.show_exposure_tab(ui),
                }
            });
        } // end MONITOR-only bottom-tabs panel

        // Central panel — the live connection table (MONITOR) or the full-window
        // DASHBOARD hub, depending on the top-level view.
        egui::CentralPanel::default()
            .frame(egui::Frame::default()
                .fill(egui::Color32::from_rgb(3, 3, 3))
                .inner_margin(egui::Margin { left: 10.0, right: 10.0, top: 6.0, bottom: 4.0 }))
            .show(ctx, |ui| {
                match self.view {
                    MainView::Monitor => self.table.show(ui, &self.records, &self.conn_history, &self.freezer.frozen_pids()),
                    MainView::Dashboard => self.show_dashboard_tab(ui),
                    MainView::Map => self.show_map_tab(ui),
                    MainView::Actions => {
                        let cases = self.action_cases();
                        let open: Vec<Case> = cases.iter().filter(|c| !self.dismissals.hides(c)).cloned().collect();
                        let suggestions = self.tuning.suggestions();
                        // Blast radius of the action awaiting YES (A3): computed once per action.
                        let pending = self.action_view.pending_confirm().cloned();
                        let impact: Vec<String> = match pending {
                            Some(a) => {
                                let key = a.label();
                                match &self.impact_cache {
                                    Some((k, v)) if *k == key => v.clone(),
                                    _ => {
                                        let v = ac::impact_lines(&a, &self.impact_input(&a));
                                        self.impact_cache = Some((key, v.clone()));
                                        v
                                    }
                                }
                            }
                            None => { self.impact_cache = None; Vec::new() }
                        };
                        let now_u = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
                        let selected = self.action_view.selected_case().map(str::to_string);
                        let (timeline, consequence, freeze) = match selected.as_ref().and_then(|s| open.iter().find(|c| &c.id == s)) {
                            Some(c) => { let c = (*c).clone(); self.case_extras(&c, now_u) }
                            None => (Vec::new(), None, None),
                        };
                        let geoip = self.geoip_status(now_u);
                        let hostnames = self.hostname_status();
                        let cx = AcContext {
                            hostnames_on: self.dns.is_enabled(),
                            hostnames: &hostnames,
                            cases: &open,
                            hidden: cases.len() - open.len(),
                            history: &self.action_history,
                            elevated: self.is_elevated,
                            deception_on: self.deception.is_enabled(),
                            updating: self.blocklist_rx.is_some(),
                            geoip: &geoip,
                            geo_updating: self.geo_updater.busy(),
                            impact: &impact,
                            suggestions: &suggestions,
                            rules: self.tuning.rules(),
                            timeline: &timeline,
                            consequence: consequence.as_deref(),
                            freeze: freeze.as_ref(),
                        };
                        let mut reqs = self.action_view.show(ui, &cx);
                        if let Some((pid, false)) = self.preview_freeze {
                            let (name, path) = self.resolver.resolve(pid);
                            if !crate::core::process_resolver::is_placeholder_name(&name) {
                                self.preview_freeze = Some((pid, true));
                                reqs.push(AcRequest::Run(Action::Freeze { pid, name, path, minutes: 30 }));
                                self.action_view.select(format!("frozen|{}", pid));
                            }
                        }
                        let t = ui.input(|i| i.time);
                        if self.preview_check && t > 6.0 && !self.records.is_empty() {
                            self.preview_check = false;
                            reqs.push(AcRequest::Check);
                        }
                        if self.preview_rdns_off && t > 12.0 {
                            self.preview_rdns_off = false;
                            reqs.push(AcRequest::Run(Action::SetHostnameLookups(false)));
                        }
                        for r in reqs {
                            match r {
                                AcRequest::Run(a)  => self.run_action(a),
                                AcRequest::Undo(id) => self.undo_action(id),
                                AcRequest::Check => { let t = ui.input(|i| i.time); self.run_safety_check(t); }
                            }
                        }
                    }
                    MainView::Guide => {
                        let back = self.guide_return.map(|(v, t)| match v {
                            MainView::Monitor => format!("MONITOR \u{00B7} {}", bottom_tab_label(t)),
                            other => other.label().to_string(),
                        });
                        let seen = self.seen_here(self.guide.selected());
                        for out in self.guide.show(ui, back.as_deref(), seen.as_ref()) {
                            match out {
                                GuideOutput::Navigate(p) => self.navigate_to(p),
                                GuideOutput::ShowProgram(name) => {
                                    self.table.search = name;
                                    self.navigate_to(Place::Monitor);
                                }
                                GuideOutput::Export      => self.export_field_guide(),
                                GuideOutput::Back        => self.guide_back(),
                            }
                        }
                    }
                }
            });

        // Scanline overlay (paint on top of everything)
        let screen_rect = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("scanlines"),
        ));
        paint_scanlines(&painter, screen_rect);

        // Hazard tape border
        paint_hazard_border(&painter, screen_rect);

        // ── Confirm-clear dialog (egui::Window, Modal not in 0.28.1) ──
        let mut clear_confirmed = false;
        let mut clear_cancelled = false;
        if self.confirm_clear {
            let target = match self.bottom_tab {
                BottomTab::Alerts    => "alert panel",
                BottomTab::Incidents => "incidents",
                BottomTab::Log       => "connection log",
                BottomTab::Map       => "map",
                BottomTab::Graph     => "graph",
                BottomTab::Timeline  => "timeline",
                BottomTab::Devices   => "device roster",
                BottomTab::Policy    => "policy list",
                BottomTab::Exposure  => "exposure list",
            };
            egui::Window::new("\u{26A0} CONFIRM CLEAR")
                .id(egui::Id::new("confirm_clear_dlg"))
                .title_bar(false)
                .movable(false)
                .resizable(false)
                .collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .frame(
                    egui::Frame::window(&ctx.style())
                        .fill(egui::Color32::from_rgb(18, 16, 10))
                        .stroke(egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(180, 55, 55)))
                        .inner_margin(egui::Margin::same(18.0)),
                )
                .show(ctx, |ui: &mut egui::Ui| {
                    ui.set_min_width(300.0);
                    ui.vertical_centered(|ui| {
                        ui.add_space(4.0);
                        ui.label(egui::RichText::new("\u{26A0}  CONFIRM CLEAR")
                            .color(egui::Color32::from_rgb(220, 65, 65))
                            .monospace().size(13.0).strong());
                    });
                    ui.add_space(10.0);
                    ui.label(egui::RichText::new(format!("Clear ALL entries in the {}?", target))
                        .monospace().size(10.5).color(theme::COLOR_TEXT));
                    ui.label(egui::RichText::new("This action cannot be undone.")
                        .monospace().size(9.5).color(theme::COLOR_TEXT_DIM));
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(
                            egui::RichText::new("YES, CLEAR")
                                .color(egui::Color32::from_rgb(220, 65, 65))
                                .monospace().size(10.0),
                        ).fill(egui::Color32::from_rgb(35, 12, 12))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(160, 50, 50))))
                        .clicked() {
                            clear_confirmed = true;
                        }
                        ui.add_space(10.0);
                        if ui.add(egui::Button::new(
                            egui::RichText::new("CANCEL")
                                .color(egui::Color32::from_rgb(160, 145, 70))
                                .monospace().size(10.0),
                        ).fill(egui::Color32::from_rgb(18, 18, 10))
                        .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(60, 55, 35))))
                        .clicked() {
                            clear_cancelled = true;
                        }
                    });
                    ui.add_space(4.0);
                });
        }
        if clear_confirmed {
            match self.bottom_tab {
                BottomTab::Alerts    => self.alerts.clear(),
                BottomTab::Log       => self.conn_log.clear(),
                BottomTab::Incidents => self.correlation.clear(),
                BottomTab::Map | BottomTab::Graph | BottomTab::Timeline | BottomTab::Devices
                | BottomTab::Policy | BottomTab::Exposure => {}
            }
            self.confirm_clear = false;
        } else if clear_cancelled {
            self.confirm_clear = false;
        }

        // ── Preset save dialog (F9) ────────────────────────────────
        if let Some(name) = self.preset_save_dialog.clone() {
            let mut save_it = false;
            let mut cancel_it = false;
            let mut buf = name;
            egui::Window::new("SAVE FILTER PRESET")
                .id(egui::Id::new("preset_save_dlg"))
                .title_bar(false).movable(false).resizable(false).collapsible(false)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0.0, 0.0))
                .frame(egui::Frame::window(&ctx.style())
                    .fill(egui::Color32::from_rgb(16, 16, 12))
                    .stroke(egui::Stroke::new(1.5_f32, egui::Color32::from_rgb(90, 80, 45)))
                    .inner_margin(egui::Margin::same(16.0)))
                .show(ctx, |ui| {
                    ui.set_min_width(280.0);
                    ui.label(egui::RichText::new("Save current filter as preset:")
                        .monospace().size(10.0).color(theme::COLOR_TEXT));
                    ui.add_space(6.0);
                    let resp = ui.add(egui::TextEdit::singleline(&mut buf)
                        .desired_width(f32::INFINITY).font(egui::TextStyle::Monospace));
                    resp.request_focus();
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { save_it = true; }
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button(egui::RichText::new("SAVE").monospace().size(10.0)).clicked() { save_it = true; }
                        if ui.button(egui::RichText::new("CANCEL").monospace().size(10.0)).clicked() { cancel_it = true; }
                    });
                });
            if save_it && !buf.trim().is_empty() {
                // Actually add the preset (this branch used to only re-save the
                // existing list, so "Save current" silently did nothing).
                let name = buf.trim().to_string();
                let preset = FilterPreset {
                    name: name.clone(),
                    filter_mode: self.table.filter.to_tag().to_string(),
                    search: self.table.search.clone(),
                };
                match self.filter_presets.iter_mut().find(|p| p.name == name) {
                    Some(existing) => *existing = preset,
                    None => self.filter_presets.push(preset),
                }
                self.save_filter_presets();
                self.preset_save_dialog = None;
            } else if save_it || cancel_it {
                self.preset_save_dialog = None;
            } else {
                self.preset_save_dialog = Some(buf);
            }
        }

        // Zero-Trust enforce + firewall cleanup confirmations.
        self.show_policy_dialogs(ctx);
        self.show_quit_prompt(ctx);

        // Floating inspect window (shown when a remote IP is selected).
        self.show_inspect_panel(ctx);

        // Floating toast notifications (corners).
        self.show_toasts(ctx);
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Mirrors perform_quit (both end in process::exit, which skips Drop).
        self.finish_firewall_jobs();
        // Persist all state before shutting down (idempotent — may already have
        // run from the close-request path).
        self.shutdown_save();

        // Stop the sniffer background thread so the process can exit cleanly
        self.sniffer.stop();
        // Stop the ETW kernel sessions (they would otherwise outlive the process).
        self.etw.shutdown();
        self.file_mon.shutdown();

        // Destroy tray icon so Windows releases the notification area slot
        #[cfg(target_os = "windows")]
        {
            self.tray_icon.take();
        }
        // Unload the WFP driver if this session loaded it (see perform_quit).
        if self.kernel_loaded_by_us {
            driver_service::unload();
        }

        // Force-exit the process — guarantees every background thread (sniffer,
        // DNS worker, blocklist updater, GeoJSON loaders) is torn down even if
        // one is mid-operation. Without this a blocked thread can keep the
        // process alive after the window closes.
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Session meta ────────────────────────────────────────────────

    #[test]
    fn session_meta_keeps_old_files_and_round_trips_grouping() {
        // A file written before grouping was remembered still loads.
        let old = r#"{"total_seen":5,"proc_timeline":{},"map_zoom":1.5,"map_center_lon":2.0,"map_center_lat":3.0}"#;
        let m: SessionMeta = serde_json::from_str(old).expect("old meta parses");
        assert_eq!(m.monitor_grouping, None, "never chosen \u{2192} the table's default (grouped)");
        assert!(m.monitor_folds.is_empty());
        let mut folds = HashMap::new();
        folds.insert("svchost".to_string(), false);
        let m = SessionMeta { monitor_grouping: Some(false), monitor_folds: folds, ..m };
        let back: SessionMeta = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back.monitor_grouping, Some(false));
        assert_eq!(back.monitor_folds.get("svchost"), Some(&false));
    }

    // ── Map marker menu ─────────────────────────────────────────────

    fn map_rec(ip: &str, port: u16, lport: u16, process: &str, pid: u32, state: &str, cls: Classification) -> ConnectionRecord {
        ConnectionRecord {
            key: ConnectionKey { protocol: "TCP".into(), local_addr: "10.0.0.2".into(), local_port: lport,
                                 remote_addr: ip.into(), remote_port: port },
            pid, state: state.into(), classification: cls, process_name: process.into(),
            process_path: String::new(), parent_process_name: String::new(),
            geo: crate::core::models::GeoInfo::default(), first_seen: 1000.0, last_seen: 1000.0,
            blocked: false, honeypot_suspect: false, intel_hit: false, policy_violation: false,
            signed: true, sig_pending: false, signer: String::new(), spawn_chain: Vec::new(),
            tx_bytes: 0, rx_bytes: 0, inbound: false,
            verdict_reason: String::new(), habit: Default::default(), evidence: Default::default(),
            intent: Default::default(),
        }
    }

    fn map_node(ip: &str, process: &str, live: bool, cls: Classification) -> MapNode {
        MapNode { lat: 0.0, lon: 0.0, cls, ip: ip.into(), process: process.into(), org: "AS1 Org".into(),
                  country: "US".into(), live, conns: 0, approx: false, accuracy_km: 0, routine: false, up_bps: 0.0, down_bps: 0.0,
                  inbound: false, focused: false, focus_conns: 0, focus_bps: 0.0 }
    }

    #[test]
    fn map_menu_lists_every_connection_behind_a_marker() {
        let recs = vec![
            map_rec("160.79.104.10", 443, 50001, "claude.exe", 11, "ESTABLISHED", Classification::Unknown),
            map_rec("160.79.104.10", 443, 50002, "claude.exe", 11, "ESTABLISHED", Classification::Unknown),
            map_rec("160.79.104.10", 443, 50003, "helper.exe", 12, "TIME_WAIT", Classification::Unknown),
            map_rec("160.79.104.11", 443, 50004, "evil.exe", 13, "ESTABLISHED", Classification::Foe),
            map_rec("9.9.9.9", 443, 50005, "other.exe", 14, "ESTABLISHED", Classification::Friend),
            ConnectionRecord { key: ConnectionKey { protocol: "UDP".into(), remote_addr: String::new(), ..Default::default() },
                               ..map_rec("", 0, 5353, "udp.exe", 15, "UDP", Classification::Unknown) },
        ];
        let a = map_node("160.79.104.10", "claude.exe", true, Classification::Unknown);
        let b = map_node("160.79.104.11", "evil.exe", true, Classification::Foe);
        let gone = map_node("160.79.104.12", "old.exe", false, Classification::Unknown);
        let (entries, total) = map_menu_entries(&[&a, &b, &gone], &recs, MAP_MENU_CAP);
        // 3 + 1 records for the two live IPs, plus one row for the log-only endpoint;
        // the unrelated IP and the UDP endpoint are not included.
        assert_eq!((entries.len(), total), (5, 5));
        assert!(entries.iter().any(|e| e.process == "helper.exe"), "a second process on the same IP is listed");
        // Live FOE first; closed / log-only rows last.
        assert_eq!(entries[0].process, "evil.exe");
        assert!(entries[..3].iter().all(|e| e.live));
        assert!(entries[3..].iter().all(|e| !e.live));
        let recent = entries.iter().find(|e| e.ip == "160.79.104.12").unwrap();
        assert_eq!((recent.port, recent.state.as_str(), recent.process.as_str()), (0, "recent", "old.exe"));
        // The cap bounds the list but the total still reports everything.
        let (capped, total) = map_menu_entries(&[&a, &b, &gone], &recs, 2);
        assert_eq!((capped.len(), total), (2, 5));
    }

    #[test]
    fn map_motion_follows_traffic() {
        assert_eq!(map_flow_packets(None), (0, 0.0), "no ETW: activity unknown, so no motion");
        assert_eq!(map_flow_packets(Some(0.0)).0, 0, "idle flows carry nothing");
        let (n1, s1) = map_flow_packets(Some(50.0));
        let (n2, s2) = map_flow_packets(Some(5_000_000.0));
        assert!(n1 >= 1 && n2 > n1 && s2 > s1, "busier = more, faster packets ({n1},{s1}) vs ({n2},{s2})");
        assert!(map_flow_packets(Some(1e12)).0 <= 3, "bounded");
    }

    #[test]
    fn map_menu_row_text_reads_cleanly() {
        let mut e = MapMenuEntry {
            ip: "160.79.104.10".into(), port: 443, process: "claude.exe".into(), pid: 11,
            state: "ESTABLISHED".into(), since: 1000.0, cls: Classification::Unknown, live: true,
            org: String::new(), country: String::new(),
        };
        let t = map_menu_row_text(&e, 1125.0);
        assert!(t.starts_with('\u{25CF}') && t.contains("160.79.104.10:443") && t.contains("claude.exe (11)")
            && t.contains("EST") && t.contains("2m 5s"), "{t}");
        e.ip = "2606:4700::1".into();
        assert!(map_menu_row_text(&e, 1125.0).contains("[2606:4700::1]:443"));
        e.port = 0; e.pid = 0; e.since = 0.0; e.live = false; e.state = "recent".into();
        let t = map_menu_row_text(&e, 1125.0);
        assert!(t.starts_with('\u{25CB}') && t.contains("recent") && !t.contains(":0"), "{t}");
    }

    #[test]
    fn mixing_egui_and_unix_clocks_would_never_expire() {
        // Documents WHY the clocks must match: evaluating a unix-stamped toast
        // against an egui-time "now" (~seconds since app start) yields a negative
        // age, so it never expires — the exact bug that was fixed in show_toasts.
        let t = ToastEntry::new(1, "x", egui::Color32::WHITE, 1_700_000_000.0);
        let egui_now = 42.0_f64; // ctx.input(|i| i.time)-style value
        assert!(!t.is_expired(egui_now), "mixed clocks never expire (the bug)");
        // With the correct (unix) clock it expires as designed.
        assert!(t.is_expired(1_700_000_000.0 + 10.0));
    }

    // ── GRAPH-tab render helpers ────────────────────────────────────

    #[test]
    fn graph_heat_decays_from_fresh_to_floor() {
        let now = 1_000_000.0_f64;
        // Touched right now → fully hot.
        assert!((graph_heat(now, now) - 1.0).abs() < 1e-6);
        // A full window old → clamped to the visibility floor.
        assert!((graph_heat(now, now - GRAPH_HEAT_WINDOW_SECS as f64) - 0.28).abs() < 1e-6);
        // Way past the window → still floored, never zero.
        assert!((graph_heat(now, now - 10_000.0) - 0.28).abs() < 1e-6);
        // Future timestamps (clock skew) never exceed 1.0.
        assert!(graph_heat(now, now + 50.0) <= 1.0);
        // Monotonic non-increasing as the node gets older.
        assert!(graph_heat(now, now - 10.0) >= graph_heat(now, now - 40.0));
    }

    #[test]
    fn graph_hash_is_deterministic_and_discriminating() {
        assert_eq!(graph_hash("ip:1.2.3.4"), graph_hash("ip:1.2.3.4"));
        assert_ne!(graph_hash("proc:chrome"), graph_hash("proc:firefox"));
        assert_ne!(graph_hash("home"), graph_hash("ip:home"));
    }

    #[test]
    fn graph_edge_keys_are_distinct_per_direction_and_split() {
        let k = graph_edge_key("proc:chrome.exe", "ip:1.2.3.4");
        assert_eq!(k, graph_edge_key("proc:chrome.exe", "ip:1.2.3.4"), "stable");
        assert_ne!(k, graph_edge_key("ip:1.2.3.4", "proc:chrome.exe"), "direction matters");
        assert_ne!(graph_edge_key("ab", "c"), graph_edge_key("a", "bc"), "the split between ids matters");
        assert_ne!(graph_edge_key("", "ip:1.2.3.4"), graph_edge_key(HOME_ID, "ip:1.2.3.4"));
    }

    #[test]
    fn graph_edge_width_scales_with_weight() {
        // Zero-weight / zero-max guard → the thin floor.
        assert!((graph_edge_width(0, 0) - 0.5).abs() < 1e-6);
        // The busiest edge hits the formula's top (0.5 + 1*2 = 2.5, under the clamp).
        assert!((graph_edge_width(10, 10) - 2.5).abs() < 1e-6);
        // Heavier is never thinner than lighter, and always clamped ≤ 3.0.
        assert!(graph_edge_width(5, 10) <= graph_edge_width(10, 10));
        assert!(graph_edge_width(1000, 1) <= 3.0);
    }

    #[test]
    fn graph_neighborhood_is_one_hop_and_symmetric() {
        let edges = vec![
            ("home".to_string(), "proc:a".to_string(), 3u32),
            ("proc:a".to_string(), "ip:1".to_string(), 2u32),
            ("proc:a".to_string(), "ip:2".to_string(), 1u32),
            ("home".to_string(), "proc:b".to_string(), 1u32),
        ];
        // Focusing a process pulls in HOME (parent) and its two IPs (children).
        let n = graph_neighborhood("proc:a", &edges);
        assert!(n.contains("proc:a") && n.contains("home"));
        assert!(n.contains("ip:1") && n.contains("ip:2"));
        assert!(!n.contains("proc:b"), "proc:b is 2 hops away, must not be included");
        // Symmetric: focusing an IP surfaces its parent process.
        let n2 = graph_neighborhood("ip:1", &edges);
        assert!(n2.contains("ip:1") && n2.contains("proc:a"));
        assert_eq!(n2.len(), 2);
    }

    // ── GRAPH-tab Phase 2 helpers ───────────────────────────────────

    #[test]
    fn graph_heat_ramp_hits_its_anchor_colors() {
        assert_eq!(graph_heat_ramp(0.0), egui::Color32::from_rgb(120, 120, 110)); // gray
        assert_eq!(graph_heat_ramp(0.5), egui::Color32::from_rgb(230, 200, 80));  // yellow
        assert_eq!(graph_heat_ramp(1.0), egui::Color32::from_rgb(230, 70, 60));   // red
        // Clamps out-of-range inputs to the endpoints.
        assert_eq!(graph_heat_ramp(-1.0), graph_heat_ramp(0.0));
        assert_eq!(graph_heat_ramp(2.0), graph_heat_ramp(1.0));
    }

    #[test]
    fn graph_smoothstep_is_bounded_and_eased() {
        assert!((graph_smoothstep(0.0) - 0.0).abs() < 1e-6);
        assert!((graph_smoothstep(1.0) - 1.0).abs() < 1e-6);
        assert!((graph_smoothstep(0.5) - 0.5).abs() < 1e-6);
        // Monotonic and clamped outside [0,1].
        assert!(graph_smoothstep(0.25) < graph_smoothstep(0.75));
        assert_eq!(graph_smoothstep(-5.0), 0.0);
        assert_eq!(graph_smoothstep(5.0), 1.0);
    }

    #[test]
    fn graph_convex_hull_wraps_the_outer_points() {
        // A unit square with one interior point — the hull is the 4 corners.
        let pts = vec![
            egui::pos2(0.0, 0.0), egui::pos2(10.0, 0.0),
            egui::pos2(10.0, 10.0), egui::pos2(0.0, 10.0),
            egui::pos2(5.0, 5.0), // interior
        ];
        let hull = graph_convex_hull(&pts);
        assert_eq!(hull.len(), 4, "interior point must be excluded: {hull:?}");
        assert!(!hull.contains(&egui::pos2(5.0, 5.0)));
        // Area of the hull is the square's area.
        assert!((graph_polygon_area(&hull) - 100.0).abs() < 1e-3);
    }

    #[test]
    fn graph_polygon_area_rejects_degenerate_slivers() {
        // Collinear points enclose ~no area (the sliver-reject guard relies on this).
        let line = vec![egui::pos2(0.0, 0.0), egui::pos2(10.0, 0.0), egui::pos2(20.0, 0.0)];
        assert!(graph_polygon_area(&line) < 1.0);
        // Fewer than 3 points → zero area.
        assert_eq!(graph_polygon_area(&[egui::pos2(1.0, 1.0)]), 0.0);
    }

    #[test]
    fn parse_geojson_extracts_line_and_multiline_skips_polygon() {
        // Round-trips a tiny GeoJSON through the F2 overlay parser: LineString and
        // each MultiLineString ring become polylines of [lon, lat]; other geometry
        // (Polygon) is skipped; a <2-point ring is dropped.
        let path = std::env::temp_dir().join("thoughtslayer_geojson_parse_test.geojson");
        let json = r#"{"type":"FeatureCollection","features":[
            {"type":"Feature","geometry":{"type":"LineString",
                "coordinates":[[10.0,20.0],[11.0,21.0]]}},
            {"type":"Feature","geometry":{"type":"MultiLineString",
                "coordinates":[[[0.0,0.0],[1.0,1.0],[2.0,2.0]],[[5.0,5.0]]]}},
            {"type":"Feature","geometry":{"type":"Polygon",
                "coordinates":[[[0.0,0.0],[1.0,0.0],[0.0,1.0]]]}}
        ]}"#;
        std::fs::write(&path, json).expect("write temp geojson");
        let mut out: Vec<Vec<[f32; 2]>> = Vec::new();
        parse_geojson_lines(&path, &mut out);
        let _ = std::fs::remove_file(&path);

        // LineString (2 pts) + one valid MultiLineString ring (3 pts). The 1-point
        // sub-ring is dropped and the Polygon is ignored.
        assert_eq!(out.len(), 2, "expected 2 rings, got {:?}", out);
        assert_eq!(out[0], vec![[10.0, 20.0], [11.0, 21.0]]);
        assert_eq!(out[1], vec![[0.0, 0.0], [1.0, 1.0], [2.0, 2.0]]);

        // A missing file is a graceful no-op (leaves `out` untouched).
        let mut empty: Vec<Vec<[f32; 2]>> = Vec::new();
        parse_geojson_lines(std::path::Path::new("does_not_exist_ts.geojson"), &mut empty);
        assert!(empty.is_empty());
    }
}
