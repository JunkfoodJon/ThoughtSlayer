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

struct ProcessInfo {
    name:      String,
    path:      String,
    cached_at: f64,
}

/// Cached result of a WinVerifyTrust check.
struct SignInfo {
    signed:    bool,
    signer:    String,
}

pub struct ProcessResolver {
    cache:             HashMap<u32, ProcessInfo>,
    sign_cache:        HashMap<String, SignInfo>, // path → signing result (permanent)
    /// pid → ppid map, rebuilt every PPID_REFRESH_INTERVAL seconds.
    ppid_map:          HashMap<u32, u32>,
    ppid_last_refresh: f64,
    /// pid → (creation time, when cached), same TTL as `cache`.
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
            start_cache: HashMap::new(),
        }
    }

    /// Creation time of `pid` (UNIX s), cached like names so a burst of
    /// connections from one process costs one OpenProcess. Captured while
    /// the process is alive, it outlives a short-lived process's exit.
    pub fn start_time(&mut self, pid: u32) -> Option<f64> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        if let Some(&(s, at)) = self.start_cache.get(&pid) {
            if now - at < CACHE_TTL { return s; }
        }
        let s = Self::process_start_unix(pid);
        self.start_cache.insert(pid, (s, now));
        s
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
        if let Some(cached) = self.cache.get(&pid) {
            if (now - cached.cached_at) < CACHE_TTL && !cached.path.is_empty() {
                return (cached.name.clone(), cached.path.clone());
            }
        }

        let (name, path) = self.lookup(pid);
        self.cache.insert(pid, ProcessInfo {
            name: name.clone(),
            path: path.clone(),
            cached_at: now,
        });
        (name, path)
    }

    /// Return the name of the parent process for a given PID.
    /// Refreshes the PPID snapshot lazily every PPID_REFRESH_INTERVAL seconds.
    pub fn resolve_parent_name(&mut self, pid: u32) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        if now - self.ppid_last_refresh >= PPID_REFRESH_INTERVAL {
            self.refresh_ppid_map();
            self.ppid_last_refresh = now;
        }

        if let Some(&ppid) = self.ppid_map.get(&pid) {
            if ppid == 0 || ppid == pid { return String::new(); }
            // Look up parent name using the name-only cache (don't recurse into full resolve)
            if let Some(info) = self.cache.get(&ppid) {
                return info.name.clone();
            }
            // Not cached yet — do a lightweight lookup
            let (name, path) = self.lookup(ppid);
            let n = name.clone();
            self.cache.insert(ppid, ProcessInfo { name, path, cached_at: now });
            return n;
        }
        String::new()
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
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        if now - self.ppid_last_refresh >= PPID_REFRESH_INTERVAL {
            self.refresh_ppid_map();
            self.ppid_last_refresh = now;
        }
        let mut out = Vec::new();
        let mut cur = pid;
        for _ in 0..6 {
            match self.ppid_map.get(&cur).copied() {
                None | Some(0) => break,
                Some(ppid) if ppid == cur => break,
                Some(ppid) => {
                    let name = if let Some(info) = self.cache.get(&ppid) {
                        info.name.clone()
                    } else {
                        let (n, p) = self.lookup(ppid);
                        self.cache.insert(ppid, ProcessInfo { name: n.clone(), path: p, cached_at: now });
                        n
                    };
                    if name.is_empty() || name.starts_with('<') { break; }
                    out.push((ppid, name));
                    cur = ppid;
                }
            }
        }
        out
    }

    /// Return the full ancestor chain for a PID: [parent, grandparent, ...].
    /// Walks up to `max_depth` levels.  Refreshes ppid_map if stale.
    pub fn resolve_spawn_chain(&mut self, pid: u32) -> Vec<String> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        if now - self.ppid_last_refresh >= PPID_REFRESH_INTERVAL {
            self.refresh_ppid_map();
            self.ppid_last_refresh = now;
        }

        let mut chain = Vec::new();
        let mut cur = pid;
        for _ in 0..6 {
            match self.ppid_map.get(&cur).copied() {
                None | Some(0) => break,
                Some(ppid) if ppid == cur => break,
                Some(ppid) => {
                    let name = if let Some(info) = self.cache.get(&ppid) {
                        info.name.clone()
                    } else {
                        let (n, p) = self.lookup(ppid);
                        self.cache.insert(ppid, ProcessInfo { name: n.clone(), path: p, cached_at: now });
                        n
                    };
                    if name.is_empty() || name.starts_with("<") { break; }
                    chain.push(name);
                    cur = ppid;
                }
            }
        }
        chain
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

    #[cfg(windows)]
    fn refresh_ppid_map(&mut self) {
        use std::ffi::OsString;
        use std::os::windows::ffi::OsStringExt;

        const TH32CS_SNAPPROCESS: u32 = 0x00000002;
        const INVALID_HANDLE_VALUE: isize = -1isize;

        #[repr(C)]
        struct PROCESSENTRY32W {
            dw_size:                u32,
            cnt_usage:              u32,
            th32_process_id:        u32,
            th32_default_heap_id:   usize,
            th32_module_id:         u32,
            cnt_threads:            u32,
            th32_parent_process_id: u32,
            pc_pri_class_base:      i32,
            dw_flags:               u32,
            sz_exe_file:            [u16; 260],
        }

        #[link(name = "kernel32")]
        extern "system" {
            fn CreateToolhelp32Snapshot(flags: u32, th32_pid: u32) -> isize;
            fn Process32FirstW(snapshot: isize, entry: *mut PROCESSENTRY32W) -> i32;
            fn Process32NextW(snapshot: isize, entry: *mut PROCESSENTRY32W) -> i32;
            fn CloseHandle(handle: isize) -> i32;
        }

        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE || snap == 0 { return; }

            let mut entry = PROCESSENTRY32W {
                dw_size:                std::mem::size_of::<PROCESSENTRY32W>() as u32,
                cnt_usage:              0,
                th32_process_id:        0,
                th32_default_heap_id:   0,
                th32_module_id:         0,
                cnt_threads:            0,
                th32_parent_process_id: 0,
                pc_pri_class_base:      0,
                dw_flags:               0,
                sz_exe_file:            [0u16; 260],
            };

            self.ppid_map.clear();

            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    let pid    = entry.th32_process_id;
                    let ppid   = entry.th32_parent_process_id;
                    self.ppid_map.insert(pid, ppid);

                    // Also cache the exe name to avoid separate OpenProcess calls later
                    let nul = entry.sz_exe_file.iter().position(|&c| c == 0).unwrap_or(260);
                    let exe_name = OsString::from_wide(&entry.sz_exe_file[..nul])
                        .to_string_lossy()
                        .to_string();
                    if !exe_name.is_empty() {
                        self.cache.entry(pid).or_insert_with(|| {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs_f64();
                            ProcessInfo { name: exe_name, path: String::new(), cached_at: now }
                        });
                    }

                    if Process32NextW(snap, &mut entry) == 0 { break; }
                }
            }
            CloseHandle(snap);
        }
    }

    #[cfg(not(windows))]
    fn refresh_ppid_map(&mut self) {
        // Not implemented on non-Windows platforms
    }

    #[cfg(windows)]
    fn lookup(&self, pid: u32) -> (String, String) {
        if pid == 0 { return ("System Idle".into(), String::new()); }
        if pid == 4 { return ("System".into(), "ntoskrnl.exe".into()); }
        match query_image_path(pid) {
            Ok(path) => {
                let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
                (name, path)
            }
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
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle == 0 { return Err(false); }
        let mut buf = [0u16; 1024];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut size);
        CloseHandle(handle);
        if ok == 0 || size == 0 { return Err(true); }
        Ok(OsString::from_wide(&buf[..size as usize]).to_string_lossy().to_string())
    }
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
}
