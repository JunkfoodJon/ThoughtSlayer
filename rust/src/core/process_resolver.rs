//! Cached PID-to-process resolver.
//!
//! Resolves PIDs to process name, executable path, and parent process name
//! with TTL caching.  Uses Windows API (OpenProcess + QueryFullProcessImageNameW +
//! CreateToolhelp32Snapshot) for lookups.  Falls back gracefully.
//!
//! Also provides:
//!   - `resolve_signing(path)` — Authenticode / WinVerifyTrust verification
//!   - `resolve_spawn_chain(pid)` — walks the PPID chain up to N ancestors

use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

const CACHE_TTL: f64 = 30.0;
/// How often to refresh the entire PPID snapshot (seconds).
const PPID_REFRESH_INTERVAL: f64 = 8.0;
/// A starting pid missing from the snapshot (it started since) re-takes the
/// snapshot at once, at most this often; between those, that one pid is
/// asked directly. A fresh child must not read as "no parents" for up to 8 s.
const PPID_MISS_INTERVAL: f64 = 1.0;

struct ProcessInfo {
    name:      String,
    path:      String,
    /// Creation time (FILETIME) of the process this was read from, when
    /// known: with the pid it names one process, so a reused pid misses.
    created:   Option<u64>,
    cached_at: f64,
}

/// One snapshot row: parent pid and creation time (FILETIME, 100-ns ticks).
type ParentLink = (u32, Option<u64>);

fn filetime_to_unix(ft: u64) -> f64 { ft as f64 / 1e7 - 11_644_473_600.0 }
fn unix_to_filetime(t: f64) -> u64 { ((t + 11_644_473_600.0) * 1e7) as u64 }

/// Which link a walk asks for: the starting pid's own, or the parent of a
/// child created at the given time.
#[derive(Clone, Copy)]
enum Ask { Start, ParentOf(Option<u64>) }

/// The ancestors of `pid`, nearest first, at most `depth`, following the
/// parent links `link` gives. Stops where a link is missing, loops, or
/// points at a process created AFTER its child: the real parent exited and
/// Windows gave its pid to someone else, who did not start the child.
fn walk_parents(pid: u32, depth: usize, mut link: impl FnMut(u32, Ask) -> Option<ParentLink>) -> Vec<u32> {
    let mut out = Vec::new();
    let Some(mut cur_link) = link(pid, Ask::Start) else { return out };
    let mut cur = pid;
    for _ in 0..depth {
        let (ppid, child_created) = cur_link;
        if ppid == 0 || ppid == cur || ppid == pid || out.contains(&ppid) { break; }
        let Some(parent_link) = link(ppid, Ask::ParentOf(child_created)) else { break };
        if let (Some(c), Some(p)) = (child_created, parent_link.1) { if p > c { break; } }
        out.push(ppid);
        cur = ppid;
        cur_link = parent_link;
    }
    out
}

/// Cached result of a WinVerifyTrust check.
struct SignInfo {
    signed:    bool,
    signer:    String,
}

pub struct ProcessResolver {
    cache:             HashMap<u32, ProcessInfo>,
    sign_cache:        HashMap<String, SignInfo>, // path → signing result (permanent)
    /// pid → (ppid, creation time), rebuilt every PPID_REFRESH_INTERVAL
    /// seconds (sooner when a pid is missing — see `link_of`).
    ppid_map:          HashMap<u32, ParentLink>,
    ppid_last_refresh: f64,
    /// When a missing starting pid last forced a snapshot (rate limit).
    ppid_miss_refresh: f64,
    /// When the snapshot was taken (FILETIME, read just before it).
    snapshot_ft:       u64,
    /// Parents found gone since the snapshot: not asked again until the next one.
    ppid_gone:         std::collections::HashSet<u32>,
    /// Snapshots taken (tests check the Idle cost with it).
    snapshots_taken:   u64,
    /// pid → (creation time, when cached), same TTL as `cache`; dropped when
    /// a snapshot shows the pid now belongs to a process created at another time.
    start_cache:       HashMap<u32, (Option<f64>, f64)>,
}

/// True for the stand-in names `resolve` returns when a process can't be
/// identified ("<exited>", "PID:1234", empty). They are not programs: a
/// learned profile keyed on one would pool unrelated processes together.
/// Case-insensitive, because learned stores key processes in lower case
/// ("pid:1234"). No real image name can collide: '<' and ':' are not legal
/// in Windows file names.
pub fn is_placeholder_name(name: &str) -> bool {
    let n = name.trim();
    is_shared_placeholder(n) || n.get(..4).map_or(false, |p| p.eq_ignore_ascii_case("pid:"))
}

/// The stand-in *every* unopenable process shares ("<exited>", or empty).
/// Narrower than `is_placeholder_name`: "PID:n" is one specific process that
/// was opened but whose path couldn't be read, so a short-lived, in-memory
/// judgement about it (a rule window of seconds to minutes) is still about a
/// single process — only learned, persisted profiles must skip it too.
pub fn is_shared_placeholder(name: &str) -> bool {
    let n = name.trim();
    n.is_empty() || n.starts_with('<')
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self {
            cache: HashMap::new(),
            sign_cache: HashMap::new(),
            ppid_map: HashMap::new(),
            ppid_last_refresh: 0.0,
            ppid_miss_refresh: 0.0,
            snapshot_ft: 0,
            ppid_gone: std::collections::HashSet::new(),
            snapshots_taken: 0,
            start_cache: HashMap::new(),
        }
    }

    /// The creation time the snapshot holds for `pid`, if any.
    fn snapshot_created(&self, pid: u32) -> Option<u64> {
        self.ppid_map.get(&pid).and_then(|l| l.1)
    }

    /// Creation time of `pid` (UNIX s), cached like names so a burst of
    /// connections from one process costs one OpenProcess. Captured while
    /// the process is alive, it outlives a short-lived process's exit.
    pub fn start_time(&mut self, pid: u32) -> Option<f64> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        if let Some(&(s, at)) = self.start_cache.get(&pid) {
            let same = match (s, self.snapshot_created(pid)) {
                (Some(s), Some(ct)) => (s - filetime_to_unix(ct)).abs() < 0.001,
                _ => true,
            };
            if now - at < CACHE_TTL && same { return s; }
        }
        let s = Self::process_start_unix(pid);
        self.start_cache.insert(pid, (s, now));
        s
    }

    /// Before a NEW connection's pid is trusted: its live creation time (one
    /// OpenProcess) against what the snapshot and the name cache hold, which
    /// may be up to 8 s old. A pid given to another process since then loses
    /// both, so `resolve` and the walk read it again. Unreadable (exited,
    /// protected): nothing to compare, nothing changed.
    pub fn check_live(&mut self, pid: u32) {
        let Some(live) = Self::process_start_unix(pid) else { return };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        self.start_cache.insert(pid, (Some(live), now));
        // Live now: a "gone" mark from its pid's previous owner no longer holds.
        self.ppid_gone.remove(&pid);
        let same = |ct: u64| (filetime_to_unix(ct) - live).abs() < 0.001;
        if self.snapshot_created(pid).map_or(false, |ct| !same(ct)) {
            self.ppid_map.remove(&pid);
        }
        if self.cache.get(&pid).map_or(false, |c| !c.created.map_or(false, same)) {
            self.cache.remove(&pid);
        }
    }

    /// Return (process_name, executable_path) for a PID.
    pub fn resolve(&mut self, pid: u32) -> (String, String) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        // Check cache — but ONLY use it if the path is non-empty.
        // refresh_ppid_map() caches processes with an empty path (name-only snapshot).
        // If we returned an empty path here, resolve_signing("") would return (false, "")
        // and trigger masquerade false-positives for every system process.
        let created = self.snapshot_created(pid);
        if let Some(cached) = self.cache.get(&pid) {
            if (now - cached.cached_at) < CACHE_TTL && !cached.path.is_empty() && Self::same_created(cached.created, created) {
                return (cached.name.clone(), cached.path.clone());
            }
        }

        // Not in the snapshot yet (it just started): learn its creation time
        // now, so a later reuse of its pid misses this entry.
        let created = match created { Some(c) => Some(c), None => self.link_of(pid, now, Ask::Start).and_then(|l| l.1) };
        let (name, path) = self.lookup(pid);
        self.cache.insert(pid, ProcessInfo {
            name: name.clone(),
            path: path.clone(),
            created,
            cached_at: now,
        });
        (name, path)
    }

    /// A cache entry is for the process the snapshot now names under its pid
    /// (unknown on either side: can't tell, so the TTL decides).
    fn same_created(cached: Option<u64>, now: Option<u64>) -> bool {
        match (cached, now) { (Some(a), Some(b)) => a == b, _ => true }
    }

    /// The name of `pid`, created at `created`: cached when it is the same
    /// process, else read now.
    fn name_of(&mut self, pid: u32, created: Option<u64>, now: f64) -> String {
        if let Some(info) = self.cache.get(&pid) {
            if Self::same_created(info.created, created) { return info.name.clone(); }
        }
        let (n, p) = self.lookup(pid);
        self.cache.insert(pid, ProcessInfo { name: n.clone(), path: p, created, cached_at: now });
        n
    }

    /// `pid`'s parent link.
    /// - A STARTING pid missing from the snapshot started since (or is gone):
    ///   take the snapshot again at once, at most once a second; in between,
    ///   ask Windows about this one pid.
    /// - A PARENT missing from a snapshot taken after its child started is
    ///   gone (explorer's userinit exited at logon): remembered as gone until
    ///   the next scheduled snapshot, never a re-snapshot. A parent of a child
    ///   newer than the snapshot may be new too: asked directly.
    fn link_of(&mut self, pid: u32, now: f64, ask: Ask) -> Option<ParentLink> {
        if let Some(&l) = self.ppid_map.get(&pid) { return Some(l); }
        if self.ppid_gone.contains(&pid) { return None; }
        match ask {
            Ask::Start if now - self.ppid_miss_refresh >= PPID_MISS_INTERVAL => {
                self.ppid_miss_refresh = now;
                self.refresh_ppid_map();
                self.ppid_last_refresh = now;
                // A snapshot this fresh is the answer: absent means gone.
                let l = self.ppid_map.get(&pid).copied();
                if l.is_none() { self.ppid_gone.insert(pid); }
                return l;
            }
            Ask::Start => {}
            Ask::ParentOf(child) => {
                if child.map_or(false, |c| c <= self.snapshot_ft) {
                    self.ppid_gone.insert(pid);
                    return None;
                }
            }
        }
        match Self::query_parent(pid) {
            Some(l) => { self.ppid_map.insert(pid, l); Some(l) }
            None => { if matches!(ask, Ask::ParentOf(_)) { self.ppid_gone.insert(pid); } None }
        }
    }

    fn refresh_if_stale(&mut self, now: f64) {
        if now - self.ppid_last_refresh >= PPID_REFRESH_INTERVAL {
            self.refresh_ppid_map();
            self.ppid_last_refresh = now;
        }
    }

    /// (pid, name) of `pid`'s ancestors, nearest first, at most `depth`,
    /// stopping at a reused pid (`walk_parents`) or one that can't be named.
    fn lineage(&mut self, pid: u32, depth: usize) -> Vec<(u32, String)> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        self.refresh_if_stale(now);
        let pids = walk_parents(pid, depth, |p, ask| self.link_of(p, now, ask));
        let mut out = Vec::new();
        for p in pids {
            let created = self.snapshot_created(p);
            let name = self.name_of(p, created, now);
            if name.is_empty() || name.starts_with('<') { break; }
            out.push((p, name));
        }
        out
    }

    /// `resolve` without the cache: for the moment of acting (freeze, end),
    /// where a PID reused within the cache's 30 s must not pass for the
    /// program the user chose.
    pub fn resolve_fresh(&mut self, pid: u32) -> (String, String) {
        self.cache.remove(&pid);
        self.resolve(pid)
    }

    /// Return the name of the parent process for a given PID ("<exited>"
    /// when it has exited — including when its pid now belongs to a process
    /// started after this one). Refreshes the PPID snapshot lazily.
    pub fn resolve_parent_name(&mut self, pid: u32) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        self.refresh_if_stale(now);
        match self.link_of(pid, now, Ask::Start) {
            None => return String::new(),
            Some((ppid, _)) if ppid == 0 || ppid == pid => return String::new(),
            Some(_) => {}
        }
        match walk_parents(pid, 1, |p, ask| self.link_of(p, now, ask)).first() {
            Some(&p) => { let created = self.snapshot_created(p); self.name_of(p, created, now) }
            None => "<exited>".into(),
        }
    }

    /// Drop expired cache entries to free memory.
    pub fn prune(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        self.cache.retain(|_, v| (now - v.cached_at) <= CACHE_TTL * 2.0);
        self.start_cache.retain(|_, (_, at)| (now - *at) <= CACHE_TTL * 2.0);
    }

    /// Ancestors of `pid` as (pid, name), nearest first: [parent, grandparent, …]
    /// up to 6 levels — same walk as `resolve_spawn_chain`, but keeping PIDs so
    /// the correlation engine can join incidents across a process tree and
    /// guard against PID reuse (a match needs pid AND name).
    pub fn resolve_lineage(&mut self, pid: u32) -> Vec<(u32, String)> {
        self.check_live(pid);
        self.lineage(pid, 6)
    }

    /// Return the full ancestor chain for a PID: [parent, grandparent, ...],
    /// up to 6 levels (see `lineage`).
    pub fn resolve_spawn_chain(&mut self, pid: u32) -> Vec<String> {
        self.lineage(pid, 6).into_iter().map(|(_, n)| n).collect()
    }

    /// Cached signing verdict for `path`, if already verified (no I/O).
    pub fn cached_signing(&self, path: &str) -> Option<(bool, String)> {
        self.sign_cache.get(path).map(|s| (s.signed, s.signer.clone()))
    }

    /// Store a verdict computed elsewhere (the background `FileIntelWorker`).
    pub fn store_signing(&mut self, path: &str, signed: bool, signer: String) {
        self.sign_cache.insert(path.to_string(), SignInfo { signed, signer });
    }

    /// Return `(signed, signer_name)` for a given executable path.
    /// Uses WinVerifyTrust on Windows (synchronous — the app itself routes
    /// first-sight verification through `FileIntelWorker` instead).
    /// Results are permanently cached by path (signatures don't change at runtime).
    pub fn resolve_signing(&mut self, path: &str) -> (bool, String) {
        if path.is_empty() {
            return (false, String::new());
        }
        if let Some(s) = self.sign_cache.get(path) {
            return (s.signed, s.signer.clone());
        }
        let (signed, signer) = Self::check_signature(path);
        self.sign_cache.insert(path.to_string(), SignInfo { signed, signer: signer.clone() });
        (signed, signer)
    }

    /// Re-take the pid → (parent, creation time) snapshot, and forget names
    /// and start times cached for a pid that now belongs to a process created
    /// at another time (the pid was reused).
    fn refresh_ppid_map(&mut self) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        let Some(rows) = system_processes() else { return };
        self.snapshots_taken += 1;
        self.snapshot_ft = unix_to_filetime(now);
        self.ppid_gone.clear();
        self.ppid_map.clear();
        for (pid, ppid, created, name) in rows {
            self.ppid_map.insert(pid, (ppid, created));
            if let Some(ct) = created {
                if self.cache.get(&pid).map_or(false, |c| !Self::same_created(c.created, Some(ct))) {
                    self.cache.remove(&pid);
                }
                let t = filetime_to_unix(ct);
                if self.start_cache.get(&pid).map_or(false, |(s, _)| s.map_or(false, |s| (s - t).abs() >= 0.001)) {
                    self.start_cache.remove(&pid);
                }
            }
            // Also cache the exe name to avoid separate OpenProcess calls later
            if !name.is_empty() {
                self.cache.entry(pid).or_insert(ProcessInfo { name, path: String::new(), created, cached_at: now });
            }
        }
    }

    /// One pid's parent link, asked directly (one OpenProcess +
    /// NtQueryInformationProcess + GetProcessTimes): for a process started
    /// since the last snapshot. None when it can't be opened.
    #[cfg(windows)]
    fn query_parent(pid: u32) -> Option<ParentLink> {
        if pid <= 4 { return None; }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn CloseHandle(handle: isize) -> i32;
            fn GetProcessTimes(handle: isize, creation: *mut u64, exit: *mut u64,
                               kernel: *mut u64, user: *mut u64) -> i32;
        }
        #[link(name = "ntdll")]
        extern "system" {
            fn NtQueryInformationProcess(h: isize, class: u32, info: *mut u8, len: u32, ret: *mut u32) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 { return None; }
            // PROCESS_BASIC_INFORMATION: 6 pointer-sized fields, 48 B on x64;
            // InheritedFromUniqueProcessId is the last, @40 (cl.exe probe).
            let mut pbi = [0usize; 6];
            let mut ret = 0u32;
            let st = NtQueryInformationProcess(h, PROCESS_BASIC_INFORMATION_CLASS, pbi.as_mut_ptr() as *mut u8,
                                               std::mem::size_of_val(&pbi) as u32, &mut ret);
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            let timed = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) != 0 && c != 0;
            CloseHandle(h);
            if st != 0 { return None; }
            Some((pbi[5] as u32, if timed { Some(c) } else { None }))
        }
    }

    #[cfg(not(windows))]
    fn query_parent(_pid: u32) -> Option<ParentLink> { None }

    #[cfg(windows)]
    fn lookup(&self, pid: u32) -> (String, String) {
        if pid == 0 { return ("System Idle".into(), String::new()); }
        if pid == 4 { return ("System".into(), "ntoskrnl.exe".into()); }
        match query_image_path(pid) {
            Ok(path) => {
                let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
                (name, path)
            }
            // Gone. Or running, but Windows wouldn't open it or name its file.
            Err(false) => ("<exited>".into(), String::new()),
            Err(true) => (format!("PID:{}", pid), String::new()),
        }
    }

    /// Creation time of `pid` as UNIX seconds, or None if the process can't be
    /// opened (exited, protected, access denied). One OpenProcess +
    /// GetProcessTimes — call it for rare decisions, not per packet.
    #[cfg(windows)]
    pub fn process_start_unix(pid: u32) -> Option<f64> {
        if pid <= 4 { return None; }
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        #[link(name = "kernel32")]
        extern "system" {
            fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
            fn CloseHandle(handle: isize) -> i32;
            // FILETIME is { DWORD low @0, DWORD high @4 }, 8 bytes, align 4
            // (verified with a cl.exe probe) — a u64 has the same little-endian
            // layout and stricter alignment, so it is passed directly.
            fn GetProcessTimes(handle: isize, creation: *mut u64, exit: *mut u64,
                               kernel: *mut u64, user: *mut u64) -> i32;
        }
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 { return None; }
            let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
            let ok = GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u);
            CloseHandle(h);
            // 100-ns ticks since 1601-01-01 → UNIX seconds.
            if ok == 0 || c == 0 { return None; }
            Some(c as f64 / 1e7 - 11_644_473_600.0)
        }
    }

    #[cfg(not(windows))]
    pub fn process_start_unix(_pid: u32) -> Option<f64> { None }

    #[cfg(not(windows))]
    fn lookup(&self, pid: u32) -> (String, String) {
        if pid == 0 { return ("System Idle".into(), String::new()); }
        (format!("PID:{}", pid), String::new())
    }

    /// Verify the Authenticode signature of `path`. Returns (signed, signer_cn).
    ///
    /// Two trust paths, like `signtool verify /a`, plus Store packages:
    /// 1. **Embedded** signature (`WTD_CHOICE_FILE`).
    /// 2. **Catalog** signature (`WTD_CHOICE_CATALOG`) when (1) reports
    ///    TRUST_E_NOSIGNATURE. Most in-box Windows binaries — cmd, powershell,
    ///    rundll32, regsvr32, mshta, wscript, cscript, winlogon — carry no
    ///    embedded signature and are signed via a system catalog. Checking the
    ///    file alone called them *unsigned*, so every one of their connections
    ///    was tagged a FOE "masquerade" (klaxon + severity-85 signal), and a
    ///    kill playbook could terminate the user's real PowerShell.
    /// 3. **Package** signature for Store / MSIX programs, whose files carry
    ///    neither (`core::package::package_signer`): the signer then reads
    ///    "Publisher (Store package)".
    ///
    /// The signer CN comes from the verified provider state
    /// (`WTHelperProvDataFromStateData` → signer chain[0]), which works for
    /// both paths. (The previous `CryptQueryObject(... ppv_context)` approach
    /// never returned a context for PKCS#7 content, so the signer was always
    /// empty.) Struct layouts were checked against the Windows SDK headers
    /// with a compiled C probe: WINTRUST_DATA 88 B (union ptr @40),
    /// WINTRUST_CATALOG_INFO 72 B (hCatAdmin @64), CATALOG_INFO 524 B,
    /// CRYPT_PROVIDER_SGNR.pasCertChain @16, CRYPT_PROVIDER_CERT 88 B (pCert @8).
    #[cfg(windows)]
    pub(crate) fn check_signature(path: &str) -> (bool, String) {
        use std::ffi::{c_void, OsString};
        use std::os::windows::ffi::OsStringExt;

        #[repr(C)]
        struct WINTRUST_FILE_INFO {
            cb_struct:       u32,
            pc_file_path:    *const u16,
            h_file:          isize,
            pgknown_subject: *mut c_void,
        }

        #[repr(C)]
        struct WINTRUST_CATALOG_INFO {
            cb_struct:               u32,
            dw_catalog_version:      u32,
            pcwsz_catalog_file_path: *const u16,
            pcwsz_member_tag:        *const u16,
            pcwsz_member_file_path:  *const u16,
            h_member_file:           isize,
            pb_calculated_file_hash: *const u8,
            cb_calculated_file_hash: u32,
            pc_catalog_context:      *mut c_void,
            h_cat_admin:             isize,
        }

        #[repr(C)]
        struct CATALOG_INFO {
            cb_struct:        u32,
            wsz_catalog_file: [u16; 260],
        }

        #[repr(C)]
        struct WINTRUST_DATA {
            cb_struct:                 u32,
            p_policy_callback_data:    *mut c_void,
            p_sys_store_callback_data: *mut c_void,
            dw_ui_choice:              u32,
            fd_revocation_checks:      u32,
            dw_union_choice:           u32,
            p_union:                   *mut c_void, // WINTRUST_FILE_INFO* | WINTRUST_CATALOG_INFO*
            dw_state_action:           u32,
            h_wvt_state_data:          isize,
            pw_url_reference:          *mut u16,
            dw_prov_flags:             u32,
            dw_ui_context:             u32,
            p_signature_settings:      *mut c_void,
        }

        // {00AAC56B-CD44-11D0-8CC2-00C04FC295EE}  WINTRUST_ACTION_GENERIC_VERIFY_V2
        // Stored as little-endian fields: Data1(4 LE), Data2(2 LE), Data3(2 LE), Data4(8 BE)
        let guid: [u8; 16] = [
            0x6b, 0xc5, 0xaa, 0x00,  // Data1 LE
            0x44, 0xcd,              // Data2 LE
            0xd0, 0x11,              // Data3 LE
            0x8c, 0xc2,              // Data4[0..1]
            0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee, // Data4[2..7]
        ];

        #[link(name = "wintrust")]
        extern "system" {
            fn WinVerifyTrust(hwnd: isize, pguid: *const u8, pdata: *mut WINTRUST_DATA) -> i32;
            fn WTHelperProvDataFromStateData(h_state: isize) -> *mut c_void;
            fn WTHelperGetProvSignerFromChain(prov: *mut c_void, idx_signer: u32,
                                              counter: i32, idx_counter: u32) -> *const u8;
            fn CryptCATAdminAcquireContext2(ph_admin: *mut isize, subsystem: *const u8,
                                            hash_alg: *const u16, policy: *const c_void, flags: u32) -> i32;
            fn CryptCATAdminCalcHashFromFileHandle2(h_admin: isize, h_file: isize,
                                                    pcb: *mut u32, pb: *mut u8, flags: u32) -> i32;
            fn CryptCATAdminEnumCatalogFromHash(h_admin: isize, pb: *const u8, cb: u32,
                                                flags: u32, ph_prev: *mut isize) -> isize;
            fn CryptCATCatalogInfoFromContext(h_cat: isize, info: *mut CATALOG_INFO, flags: u32) -> i32;
            fn CryptCATAdminReleaseCatalogContext(h_admin: isize, h_cat: isize, flags: u32) -> i32;
            fn CryptCATAdminReleaseContext(h_admin: isize, flags: u32) -> i32;
        }

        #[link(name = "crypt32")]
        extern "system" {
            fn CertGetNameStringW(
                cert_ctx:    *const c_void,
                name_type:   u32,
                flags:       u32,
                type_para:   *mut c_void,
                name_string: *mut u16,
                cch_name:    u32,
            ) -> u32;
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateFileW(name: *const u16, access: u32, share: u32, sa: *mut c_void,
                           disposition: u32, flags: u32, template: isize) -> isize;
            fn CloseHandle(h: isize) -> i32;
        }

        const TRUST_E_NOSIGNATURE: i32 = 0x800B0100_u32 as i32;
        const WTD_STATEACTION_VERIFY: u32 = 1;
        const WTD_STATEACTION_CLOSE: u32 = 2;
        const INVALID_HANDLE: isize = -1;

        /// Run WinVerifyTrust for one union choice, extract the signer CN from
        /// the provider state on success, and always close the state.
        unsafe fn verify(guid: &[u8; 16], choice: u32, union_ptr: *mut c_void) -> (i32, String) {
            let mut td = WINTRUST_DATA {
                cb_struct:                 std::mem::size_of::<WINTRUST_DATA>() as u32,
                p_policy_callback_data:    std::ptr::null_mut(),
                p_sys_store_callback_data: std::ptr::null_mut(),
                dw_ui_choice:              2,    // WTD_UI_NONE
                fd_revocation_checks:      0,    // WTD_REVOKE_NONE
                dw_union_choice:           choice,
                p_union:                   union_ptr,
                dw_state_action:           WTD_STATEACTION_VERIFY,
                h_wvt_state_data:          0,
                pw_url_reference:          std::ptr::null_mut(),
                dw_prov_flags:             0x10, // WTD_CACHE_ONLY_URL_RETRIEVAL (no network)
                dw_ui_context:             0,
                p_signature_settings:      std::ptr::null_mut(),
            };
            let status = WinVerifyTrust(-1, guid.as_ptr(), &mut td);
            let mut cn = String::new();
            if status == 0 && td.h_wvt_state_data != 0 {
                let prov = WTHelperProvDataFromStateData(td.h_wvt_state_data);
                if !prov.is_null() {
                    let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                    if !sgnr.is_null() {
                        let chain_len = *(sgnr.add(12) as *const u32);
                        let chain = *(sgnr.add(16) as *const *const u8);
                        if chain_len > 0 && !chain.is_null() {
                            let cert = *(chain.add(8) as *const *const c_void);
                            if !cert.is_null() {
                                let mut buf = [0u16; 512];
                                // CERT_NAME_SIMPLE_DISPLAY_TYPE = 4
                                let n = CertGetNameStringW(cert, 4, 0, std::ptr::null_mut(),
                                                           buf.as_mut_ptr(), buf.len() as u32);
                                if n > 1 {
                                    let end = buf[..(n as usize - 1)].iter().position(|&c| c == 0)
                                        .unwrap_or(n as usize - 1);
                                    cn = OsString::from_wide(&buf[..end]).to_string_lossy().into_owned();
                                }
                            }
                        }
                    }
                }
            }
            td.dw_state_action = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(-1, guid.as_ptr(), &mut td);
            (status, cn)
        }

        unsafe {
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();

            // 1. Embedded signature.
            let mut file_info = WINTRUST_FILE_INFO {
                cb_struct:       std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
                pc_file_path:    wide.as_ptr(),
                h_file:          0,
                pgknown_subject: std::ptr::null_mut(),
            };
            let (status, cn) = verify(&guid, 1 /* WTD_CHOICE_FILE */,
                                      &mut file_info as *mut _ as *mut c_void);
            if status == 0 { return (true, cn); }
            if status != TRUST_E_NOSIGNATURE { return (false, String::new()); }

            // 2. Catalog signature.
            // GENERIC_READ, share read|write|delete, OPEN_EXISTING.
            let h_file = CreateFileW(wide.as_ptr(), 0x8000_0000, 0x7, std::ptr::null_mut(), 3, 0, 0);
            if h_file == INVALID_HANDLE || h_file == 0 {
                return crate::core::package::package_signer(path).map_or((false, String::new()), |s| (true, s));
            }

            let mut result = (false, String::new());
            // Current catalogs index SHA-256; older ones only SHA-1 (NULL = SHA-1).
            let sha256: Vec<u16> = "SHA256".encode_utf16().chain(std::iter::once(0)).collect();
            'algs: for alg in [sha256.as_ptr(), std::ptr::null()] {
                let mut h_admin: isize = 0;
                if CryptCATAdminAcquireContext2(&mut h_admin, std::ptr::null(), alg,
                                                std::ptr::null(), 0) == 0 { continue; }
                let mut cb: u32 = 0;
                CryptCATAdminCalcHashFromFileHandle2(h_admin, h_file, &mut cb, std::ptr::null_mut(), 0);
                let mut hash = vec![0u8; cb.max(1) as usize];
                if cb == 0 || CryptCATAdminCalcHashFromFileHandle2(h_admin, h_file, &mut cb,
                                                                   hash.as_mut_ptr(), 0) == 0 {
                    CryptCATAdminReleaseContext(h_admin, 0);
                    continue;
                }
                hash.truncate(cb as usize);
                let h_cat = CryptCATAdminEnumCatalogFromHash(h_admin, hash.as_ptr(), cb, 0,
                                                             std::ptr::null_mut());
                if h_cat == 0 {
                    CryptCATAdminReleaseContext(h_admin, 0);
                    continue;
                }
                let mut ci = CATALOG_INFO { cb_struct: std::mem::size_of::<CATALOG_INFO>() as u32,
                                            wsz_catalog_file: [0; 260] };
                if CryptCATCatalogInfoFromContext(h_cat, &mut ci, 0) != 0 {
                    let tag: Vec<u16> = hash.iter().map(|b| format!("{:02X}", b)).collect::<String>()
                        .encode_utf16().chain(std::iter::once(0)).collect();
                    let mut cat_info = WINTRUST_CATALOG_INFO {
                        cb_struct:               std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        dw_catalog_version:      0,
                        pcwsz_catalog_file_path: ci.wsz_catalog_file.as_ptr(),
                        pcwsz_member_tag:        tag.as_ptr(),
                        pcwsz_member_file_path:  wide.as_ptr(),
                        h_member_file:           h_file,
                        pb_calculated_file_hash: hash.as_ptr(),
                        cb_calculated_file_hash: cb,
                        pc_catalog_context:      std::ptr::null_mut(),
                        h_cat_admin:             h_admin,
                    };
                    let (st, cn) = verify(&guid, 2 /* WTD_CHOICE_CATALOG */,
                                          &mut cat_info as *mut _ as *mut c_void);
                    if st == 0 { result = (true, cn); }
                }
                CryptCATAdminReleaseCatalogContext(h_admin, h_cat, 0);
                CryptCATAdminReleaseContext(h_admin, 0);
                if result.0 { break 'algs; }
            }
            CloseHandle(h_file);
            // 3. Store / MSIX package: the package is signed, not the file
            //    (core/package.rs — only a real installed package folder).
            if !result.0 {
                if let Some(s) = crate::core::package::package_signer(path) { result = (true, s); }
            }
            result
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn check_signature(_path: &str) -> (bool, String) {
        (false, String::new())
    }
}

/// Full image path of a running process (uncached — one OpenProcess; for
/// rare events, e.g. an ETW callback naming a short-lived opener before it
/// exits). None when it can't be opened or named.
#[cfg(windows)]
pub fn image_path(pid: u32) -> Option<String> {
    if pid <= 4 { return None; }
    query_image_path(pid).ok()
}

#[cfg(not(windows))]
pub fn image_path(_pid: u32) -> Option<String> { None }

/// OpenProcess + QueryFullProcessImageNameW. Err(false): couldn't open it
/// (exited, or access denied); Err(true): opened but not nameable.
/// Every process as (pid, parent pid, creation time, image name), from one
/// NtQuerySystemInformation(SystemProcessInformation) call — what Toolhelp
/// uses underneath, plus the creation time that tells a reused pid apart.
/// No OpenProcess: protected processes are included.
#[cfg(windows)]
fn system_processes() -> Option<Vec<(u32, u32, Option<u64>, String)>> {
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    // SYSTEM_PROCESS_INFORMATION (x64, cl.exe probe against winternl.h):
    // NextEntryOffset u32 @0, CreateTime @32 (inside Reserved1 @8..56),
    // ImageName.Length u16 @56, ImageName.Buffer @64, UniqueProcessId @80,
    // InheritedFromUniqueProcessId @88.
    const P: usize = std::mem::size_of::<usize>();
    const OFF_CREATE: usize = 32;
    const OFF_NAME_LEN: usize = 56;
    const OFF_NAME_BUF: usize = 56 + P;
    const OFF_PID: usize = (56 + 2 * P + 4 + P - 1) / P * P;
    const OFF_PPID: usize = OFF_PID + P;
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(class: u32, info: *mut u8, len: u32, ret: *mut u32) -> i32;
    }
    let mut buf: Vec<u64> = vec![0; 512 * 1024 / 8];
    for _ in 0..4 {
        let mut ret = 0u32;
        let st = unsafe { NtQuerySystemInformation(SYSTEM_PROCESS_INFORMATION_CLASS, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut ret) };
        if st == STATUS_INFO_LENGTH_MISMATCH {
            // Grow past what was asked for: processes start between calls.
            buf = vec![0; (ret as usize + 64 * 1024) / 8 + 1];
            continue;
        }
        if st != 0 { return None; }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, buf.len() * 8) };
        let (start, end) = (bytes.as_ptr() as usize, bytes.as_ptr() as usize + bytes.len());
        let rd_u32 = |o: usize| bytes.get(o..o + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
        let rd_u64 = |o: usize| bytes.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        let rd_ptr = |o: usize| bytes.get(o..o + P).map(|b| { let mut a = [0u8; 8]; a[..P].copy_from_slice(b); u64::from_le_bytes(a) as usize });
        let mut out = Vec::with_capacity(512);
        let mut off = 0usize;
        loop {
            let (Some(next), Some(created), Some(pid), Some(ppid)) =
                (rd_u32(off), rd_u64(off + OFF_CREATE), rd_ptr(off + OFF_PID), rd_ptr(off + OFF_PPID)) else { break };
            let len = bytes.get(off + OFF_NAME_LEN..off + OFF_NAME_LEN + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]) as usize);
            let name_at = rd_ptr(off + OFF_NAME_BUF).unwrap_or(0);
            // The name lives inside this buffer; anything else is not read.
            let name = if name_at != 0 && len > 0 && name_at >= start && name_at + len <= end && name_at % 2 == 0 {
                String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(name_at as *const u16, len / 2) })
            } else if pid == 4 { "System".into() } else { String::new() };
            out.push((pid as u32, ppid as u32, if created == 0 { None } else { Some(created) }, name));
            if next == 0 { break; }
            off += next as usize;
        }
        return Some(out);
    }
    None
}

#[cfg(not(windows))]
fn system_processes() -> Option<Vec<(u32, u32, Option<u64>, String)>> { None }

/// The image path, or whether the process is still there: `Err(false)` = no
/// such process, `Err(true)` = running but Windows wouldn't say (a process
/// this app may not open read `<exited>` before, which wasn't true).
#[cfg(windows)]
fn query_image_path(pid: u32) -> Result<String, bool> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;

    // PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(handle: isize) -> i32;
        fn QueryFullProcessImageNameW(
            handle: isize,
            flags: u32,
            name: *mut u16,
            size: *mut u32,
        ) -> i32;
    }

    unsafe {
        const ERROR_ACCESS_DENIED: i32 = 5;
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 { return Err(std::io::Error::last_os_error().raw_os_error() == Some(ERROR_ACCESS_DENIED)); }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 { return Err(true); }
        Ok(OsString::from_wide(&buf[..size as usize]).to_string_lossy().to_string())
    }
}

// ── Per-process detail (SERVICE_ID_MAP_PLAN A-6) ────────────────────

/// What a program file says about itself in its version resource. The file
/// writes this itself, so it is a *claim*, never verified: the signature is.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct VersionInfo {
    pub company:     String,
    pub product:     String,
    pub description: String,
}

impl VersionInfo {
    /// "LGHUB Updater · Logitech, Inc." — None when the file names nothing.
    pub fn words(&self) -> Option<String> {
        let what = if !self.description.is_empty() { &self.description } else { &self.product };
        match (what.is_empty(), self.company.is_empty()) {
            (true, true) => None,
            (false, true) => Some(what.clone()),
            (true, false) => Some(self.company.clone()),
            (false, false) => Some(format!("{} \u{00B7} {}", what, self.company)),
        }
    }
}

/// The command line a process was started with (one OpenProcess +
/// NtQueryInformationProcess). None when Windows refuses: other accounts'
/// processes (svchost) need Administrator (A-6 probe, 2026-10-30: error 5).
#[cfg(windows)]
pub fn command_line(pid: u32) -> Option<String> {
    if pid <= 4 { return None; }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(handle: isize) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtQueryInformationProcess(h: isize, class: u32, info: *mut u8, len: u32, ret: *mut u32) -> i32;
    }
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h == 0 { return None; }
        // UNICODE_STRING (16 bytes: Length u16 @0, Buffer @8 — probe) and
        // the text it points to, both inside this buffer. u64-backed: aligned.
        let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
        let mut ret = 0u32;
        let st = NtQueryInformationProcess(h, PROCESS_COMMAND_LINE_INFORMATION, buf.as_mut_ptr() as *mut u8, (buf.len() * 8) as u32, &mut ret);
        CloseHandle(h);
        if st != 0 { return None; }
        let len = *(buf.as_ptr() as *const u16) as usize / 2;
        let p = *(buf.as_ptr().add(1) as *const *const u16);
        let start = buf.as_ptr() as usize;
        let end = start + buf.len() * 8;
        let a = p as usize;
        if p.is_null() || a < start || a + len * 2 > end { return None; }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        Some(s.trim().to_string())
    }
}

#[cfg(not(windows))]
pub fn command_line(_pid: u32) -> Option<String> { None }

/// The version resource's company / product / description (file read: call
/// it off the UI thread — the file-intel worker does).
#[cfg(windows)]
pub fn version_info(path: &str) -> Option<VersionInfo> {
    if path.is_empty() { return None; }
    #[link(name = "version")]
    extern "system" {
        fn GetFileVersionInfoSizeW(file: *const u16, handle: *mut u32) -> u32;
        fn GetFileVersionInfoW(file: *const u16, handle: u32, len: u32, data: *mut u8) -> i32;
        fn VerQueryValueW(block: *const u8, sub: *const u16, out: *mut *const u8, len: *mut u32) -> i32;
    }
    let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() };
    unsafe {
        let file = wide(path);
        let mut dummy = 0u32;
        let n = GetFileVersionInfoSizeW(file.as_ptr(), &mut dummy);
        if n == 0 || n > 4 * 1024 * 1024 { return None; }
        let mut data: Vec<u64> = vec![0; (n as usize).div_ceil(8)];
        let block = data.as_mut_ptr() as *mut u8;
        if GetFileVersionInfoW(file.as_ptr(), 0, n, block) == 0 { return None; }
        let (lo, hi) = (block as usize, block as usize + n as usize);
        let query = |sub: &str| -> Option<(*const u8, u32)> {
            let mut out: *const u8 = std::ptr::null();
            let mut len = 0u32;
            if VerQueryValueW(block, wide(sub).as_ptr(), &mut out, &mut len) == 0 || out.is_null() { return None; }
            // The value points into the block it was given.
            ((out as usize) >= lo && (out as usize) < hi).then_some((out, len))
        };
        // The first language/code page the file lists, else US English / Unicode.
        let (lang, cp) = match query(r"\VarFileInfo\Translation") {
            Some((p, len)) if len >= 4 => (*(p as *const u16), *(p as *const u16).add(1)),
            _ => (0x0409, 0x04B0),
        };
        let text = |key: &str| -> String {
            match query(&format!(r"\StringFileInfo\{:04x}{:04x}\{}", lang, cp, key)) {
                Some((p, len)) if len > 0 => {
                    let n = (len as usize).min((hi - p as usize) / 2);
                    String::from_utf16_lossy(std::slice::from_raw_parts(p as *const u16, n))
                        .trim_end_matches('\0').trim().to_string()
                }
                _ => String::new(),
            }
        };
        let v = VersionInfo { company: text("CompanyName"), product: text("ProductName"), description: text("FileDescription") };
        (v != VersionInfo::default()).then_some(v)
    }
}

#[cfg(not(windows))]
pub fn version_info(_path: &str) -> Option<VersionInfo> { None }

/// A command line safe to put in an export: values of secret-looking
/// options ("--token x", "password=x", "/p:x") and long opaque strings
/// (keys, session ids) become "[redacted]". The program path stays.
pub fn redact_command_line(cmd: &str) -> String {
    const SECRET: [&str; 10] = ["token", "password", "passwd", "pwd", "secret", "key", "auth", "session", "cookie", "credential"];
    let secretish = |name: &str| {
        let n = name.trim_start_matches(['-', '/']).to_ascii_lowercase();
        !n.is_empty() && SECRET.iter().any(|s| n.contains(s))
    };
    // Long runs of letters/digits with no spaces, mixed case or digits: keys, ids.
    let opaque = |w: &str| {
        let core: String = w.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
        core.len() >= 24 && core.chars().any(|c| c.is_ascii_digit())
            && !w.contains('\\') && !w.contains('/')
    };
    let mut out: Vec<String> = Vec::new();
    let mut hide_next = false;
    for (i, w) in cmd.split_whitespace().enumerate() {
        if i == 0 { out.push(w.to_string()); continue; }
        if hide_next { out.push("[redacted]".into()); hide_next = false; continue; }
        if let Some((k, _)) = w.split_once(['=', ':']) {
            if secretish(k) { out.push(format!("{}=[redacted]", k)); continue; }
        }
        if (w.starts_with('-') || w.starts_with('/')) && secretish(w) { out.push(w.to_string()); hide_next = true; continue; }
        if opaque(w) { out.push("[redacted]".into()); continue; }
        out.push(w.to_string());
    }
    out.join(" ")
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    /// Live check against in-box binaries: cmd/powershell/rundll32 are
    /// catalog-signed (no embedded signature) and must verify as signed;
    /// notepad-style embedded signatures must too. A non-PE file must not.
    #[test]
    fn catalog_and_embedded_signatures_verify() {
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        for exe in ["cmd.exe", "rundll32.exe", r"WindowsPowerShell\v1.0\powershell.exe", "svchost.exe"] {
            let p = format!(r"{}\System32\{}", sys, exe);
            if !std::path::Path::new(&p).exists() { continue; }
            let (signed, cn) = ProcessResolver::check_signature(&p);
            assert!(signed, "{} should verify (catalog or embedded)", p);
            assert!(!cn.is_empty(), "{} signer CN should be extracted", p);
        }
        let tmp = std::env::temp_dir().join(format!("ts_unsigned_{}.exe", std::process::id()));
        std::fs::write(&tmp, b"not a PE").unwrap();
        assert!(!ProcessResolver::check_signature(tmp.to_str().unwrap()).0);
        let _ = std::fs::remove_file(&tmp);
    }

    /// Store apps: a real executable inside an installed package verifies —
    /// by its own signature, or by the package's (PhotosLegacy ships an
    /// exe Windows itself calls NotSigned).
    #[test]
    fn store_app_executables_verify_through_their_package() {
        let candidates = [("Microsoft.PhotosLegacy_8wekyb3d8bbwe", "Microsoft.Photos.exe"),
                          ("Microsoft.WindowsCalculator_8wekyb3d8bbwe", "CalculatorApp.exe"),
                          ("Microsoft.WindowsNotepad_8wekyb3d8bbwe", r"Notepad\Notepad.exe"),
                          ("Microsoft.WindowsStore_8wekyb3d8bbwe", "WinStore.App.exe")];
        let mut checked = Vec::new();
        for (family, exe) in candidates {
            let Some((_, folder)) = crate::core::package::installed_package_of_family(family) else { continue };
            let p = format!(r"{}\{}", folder.trim_end_matches('\\'), exe);
            if !std::path::Path::new(&p).exists() { continue; }
            let (signed, cn) = ProcessResolver::check_signature(&p);
            assert!(signed, "{p} should verify");
            assert!(cn.contains("Microsoft"), "{p}: {cn}");
            checked.push(format!("{exe}: {cn}"));
        }
        eprintln!("store executables checked: {checked:?}");
    }

    #[cfg(windows)]
    #[test]
    fn a_process_that_is_not_there_reads_as_exited() {
        // No Windows process id is this large or odd.
        assert_eq!(query_image_path(0xFFFF_FFF1), Err(false));
        assert!(query_image_path(std::process::id()).is_ok());
    }

    /// Live: a process this one may not open is not called exited.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_denied_is_not_exited() {
        let all = system_processes().expect("process list");
        for (pid, _, _, name) in all.iter().filter(|p| ["csrss.exe", "services.exe", "smss.exe"].contains(&p.3.to_lowercase().as_str())) {
            let got = ProcessResolver::new().lookup(*pid);
            println!("{name} (pid {pid}) reads {:?}", got.0);
            assert_ne!(got.0, "<exited>", "{name} is running");
        }
    }

    #[test]
    fn shared_placeholder_is_narrower_than_placeholder() {
        for n in ["<exited>", "", "  "] { assert!(is_shared_placeholder(n), "{n:?}"); }
        for n in ["PID:4242", "pid:4242", "chrome.exe"] { assert!(!is_shared_placeholder(n), "{n}"); }
    }

    #[test]
    fn placeholder_names_are_recognised() {
        for n in ["<exited>", "PID:4242", "pid:4242", "", "  "] { assert!(is_placeholder_name(n), "{n:?}"); }
        for n in ["chrome.exe", "System", "svchost.exe", "pidgin.exe", "p"] { assert!(!is_placeholder_name(n), "{n}"); }
    }

    #[test]
    fn own_start_time_is_recent_and_pseudo_pids_are_none() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
        let t = ProcessResolver::process_start_unix(std::process::id()).expect("own process");
        assert!(t <= now + 1.0 && now - t < 3600.0, "start {t} vs now {now}");
        assert!(ProcessResolver::process_start_unix(0).is_none());
        assert!(ProcessResolver::process_start_unix(4).is_none());
    }

    /// BATCH4 second audit #3: a child started after the snapshot still has
    /// its parent — the first through an at-once re-snapshot, the second
    /// (inside the 1 s rate limit) through a direct read.
    #[test]
    fn a_child_started_after_the_snapshot_still_has_its_parent() {
        let me = std::process::id();
        let mut r = ProcessResolver::new();
        let _ = r.resolve_lineage(me); // the snapshot is taken now
        // `cmd /c pause` waits on its (piped) stdin; no grandchild outlives the kill.
        let spawn = || std::process::Command::new("cmd").args(["/c", "pause"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::null()).spawn().expect("cmd");
        let (mut a, mut b) = (spawn(), spawn());
        let la = r.resolve_lineage(a.id());
        let lb = r.resolve_lineage(b.id());
        let pa = r.resolve_parent_name(a.id());
        for c in [&mut a, &mut b] { let _ = c.kill(); let _ = c.wait(); }
        assert_eq!(la.first().map(|x| x.0), Some(me), "{la:?}");
        assert_eq!(lb.first().map(|x| x.0), Some(me), "{lb:?}");
        assert!(!pa.is_empty() && !pa.starts_with('<'), "{pa}");
    }

    /// BATCH4 second audit #6: a parent link to a process created after the
    /// child is a reused pid — the walk stops there.
    #[test]
    fn a_reused_parent_pid_ends_the_walk() {
        let map: HashMap<u32, ParentLink> = [
            (100, (5000, Some(50))), (5000, (1, Some(80))),           // 5000 started after 100
            (200, (300, Some(90))), (300, (1, Some(10))), (1, (0, Some(1))),
            (400, (500, None)), (500, (1, Some(5))),                    // unknown: can't tell, kept
        ].into_iter().collect();
        assert!(walk_parents(100, 6, |p, _| map.get(&p).copied()).is_empty());
        assert_eq!(walk_parents(200, 6, |p, _| map.get(&p).copied()), vec![300, 1]);
        assert_eq!(walk_parents(200, 1, |p, _| map.get(&p).copied()), vec![300]);
        assert_eq!(walk_parents(400, 6, |p, _| map.get(&p).copied()), vec![500, 1]);
        assert!(walk_parents(999, 6, |p, _| map.get(&p).copied()).is_empty(), "unknown pid");
    }

    /// The snapshot carries real creation times (CreateTime @32 matches
    /// GetProcessTimes), and a cached name for a pid whose creation time
    /// changed is dropped (#6: caches keyed on pid AND creation time).
    #[test]
    fn snapshot_creation_times_are_real_and_reuse_drops_the_cached_name() {
        let me = std::process::id();
        let rows = system_processes().expect("snapshot");
        let (_, ppid, created, name) = rows.iter().find(|r| r.0 == me).cloned().expect("ourselves");
        let own = ProcessResolver::process_start_unix(me).expect("own start");
        assert!((filetime_to_unix(created.expect("created")) - own).abs() < 0.001, "snapshot vs GetProcessTimes");
        assert!(name.to_ascii_lowercase().ends_with(".exe"), "{name}");
        assert!(rows.iter().any(|r| r.0 == ppid), "our parent is listed");
        let mut r = ProcessResolver::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        r.cache.insert(me, ProcessInfo { name: "old.exe".into(), path: r"C:\old.exe".into(), created: Some(1), cached_at: now });
        r.start_cache.insert(me, (Some(1.0), now));
        r.refresh_ppid_map();
        assert_ne!(r.resolve(me).0, "old.exe", "a reused pid's cached name is not returned");
        assert!((r.start_time(me).unwrap() - own).abs() < 0.001);
    }

    /// Round 2, #6: a snapshot row and cached name for a pid that now belongs
    /// to another process (live creation time differs) are not trusted on a
    /// new connection — neither the name nor the walk's first link.
    #[test]
    fn a_new_connections_pid_is_checked_against_its_live_creation_time() {
        let me = std::process::id();
        let real_parent = system_processes().unwrap().into_iter().find(|r| r.0 == me).unwrap().1;
        let mut r = ProcessResolver::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        r.refresh_ppid_map();
        r.ppid_last_refresh = now;
        // The pid's previous owner, as an old snapshot and cache would hold it.
        r.ppid_map.insert(me, (4_000_000_001, Some(1)));
        r.cache.insert(me, ProcessInfo { name: "old.exe".into(), path: r"C:\old.exe".into(), created: Some(1), cached_at: now });
        r.check_live(me);
        assert_ne!(r.resolve(me).0, "old.exe");
        assert_eq!(r.resolve_spawn_chain(me).len(), r.resolve_lineage(me).len());
        assert_eq!(r.resolve_lineage(me).first().map(|x| x.0), Some(real_parent));
    }

    /// Round 3, R1: a pid marked gone (its previous owner exited) and given
    /// to a live process is read again once a new connection checks it.
    #[test]
    fn a_gone_mark_is_dropped_when_the_pid_is_live_again() {
        let me = std::process::id();
        let real_parent = system_processes().unwrap().into_iter().find(|r| r.0 == me).unwrap().1;
        let mut r = ProcessResolver::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        r.refresh_ppid_map();
        r.ppid_last_refresh = now;
        r.ppid_miss_refresh = now; // no forced snapshot within the second
        r.ppid_map.remove(&me);
        r.ppid_gone.insert(me);
        assert!(r.resolve_spawn_chain(me).is_empty(), "marked gone");
        r.check_live(me);
        assert_eq!(r.resolve_spawn_chain(me).len(), r.resolve_lineage(me).len());
        assert_eq!(r.resolve_lineage(me).first().map(|x| x.0), Some(real_parent));
    }

    /// Round 2, N3: a parent missing from a snapshot taken after its child
    /// started is gone — remembered, never a re-snapshot. Only a missing
    /// STARTING pid re-takes the snapshot (at most once a second).
    #[test]
    fn a_gone_parent_never_forces_a_snapshot() {
        let mut r = ProcessResolver::new();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs_f64();
        r.ppid_last_refresh = now;
        r.snapshot_ft = unix_to_filetime(now);
        // Child (fake pid) seen in the snapshot, started 100 s before it; its parent exited.
        r.ppid_map.insert(4_000_000_001, (4_000_000_003, Some(unix_to_filetime(now - 100.0))));
        for _ in 0..3 { assert!(r.resolve_spawn_chain(4_000_000_001).is_empty()); }
        assert_eq!(r.snapshots_taken, 0, "a gone parent costs no snapshot");
        // A starting pid that isn't there: one snapshot, then remembered gone.
        for _ in 0..3 { assert!(r.resolve_spawn_chain(4_000_000_005).is_empty()); }
        assert_eq!(r.snapshots_taken, 1);
    }

    #[test]
    fn command_lines_are_redacted_for_export() {
        let r = redact_command_line(r#"C:\x\app.exe --token abc123 --mode fast password=hunter2 --resume=040fea6c-ee46-4690-b283-07defb342e48 /p:x C:\Users\a\file.txt"#);
        assert!(r.starts_with(r"C:\x\app.exe --token [redacted] --mode fast password=[redacted]"), "{r}");
        assert!(!r.contains("hunter2") && !r.contains("abc123") && !r.contains("040fea6c"), "{r}");
        assert!(r.contains(r"C:\Users\a\file.txt"), "paths stay: {r}");
        assert_eq!(redact_command_line(r"C:\Windows\system32\svchost.exe -k netsvcs -p"), r"C:\Windows\system32\svchost.exe -k netsvcs -p");
    }

    #[test]
    fn live_own_command_line_and_version() {
        let me = command_line(std::process::id()).expect("our own command line");
        assert!(!me.is_empty());
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let v = version_info(&format!(r"{}\System32\cmd.exe", sys)).expect("cmd.exe has a version resource");
        assert!(v.company.contains("Microsoft"), "{:?}", v);
        assert!(v.words().is_some());
    }
}
