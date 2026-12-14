//! DLL sideloading on the wire (INTELLIGENCE_BATCH2 D6, ATT&CK T1574.002).
//!
//! "Signed = fine" underpins a lot of trust: the evidence ledger, masquerade
//! checks and BINARY-SWAP all ask whether the *program file* is signed. The
//! sideloading attack keeps that file genuine: it copies a signed program
//! into a folder the user can write, and drops a DLL next to it named like
//! one Windows provides (`version.dll`, `winhttp.dll`, `dbghelp.dll`…).
//! Windows looks in the program's own folder first, so the signed program
//! loads the attacker's code — and every connection it then makes carries the
//! signed program's name and publisher.
//!
//! When a **signed** program in a **user-writable** folder first talks to the
//! internet, its loaded modules are read (`K32EnumProcessModulesEx`, on a
//! background thread). A module fires when all of these hold:
//! - it sits in the program's own folder (or below it);
//! - its file name is also a DLL in `%SystemRoot%\System32` — the name a
//!   hijack has to use;
//! - it is not signed (embedded, catalog or package — `check_signature`).
//!
//! A live survey (2026-09-26) found every app-local copy of a system-named
//! DLL on this machine signed (VC++ runtime, D3DCompiler). Runtimes that
//! programs legitimately carry with them (VC++, UCRT, d3dcompiler, Vulkan)
//! are reported quietly when unsigned; any other system name is loud.
//!
//! Local only; each (program, module) is judged once per session.

use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

use crate::core::process_resolver::ProcessResolver;

/// Severity for an unsigned system-named DLL beside a signed program.
pub const SEV_SIDELOAD: u8 = 85;
/// Severity when the name is a runtime programs often carry themselves.
pub const SEV_RUNTIME: u8 = 50;
const MAX_SCANNED: usize = 2048;

/// DLL families programs legitimately ship next to their exe.
pub fn is_app_local_runtime(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["msvcp", "vcruntime", "concrt", "vccorlib", "mfc", "ucrtbase", "api-ms-win-", "d3dcompiler_", "vulkan-1",
     "msvcr", "atl1"]
        .iter().any(|p| n.starts_with(p))
}

/// Is `module` a sideloading candidate for `exe`? Pure: `in_system32(name)`
/// answers whether Windows ships a DLL of that name. Returns whether it is an
/// app-local runtime (quiet) when it is a candidate.
pub fn candidate(exe: &str, module: &str, in_system32: impl Fn(&str) -> bool) -> Option<bool> {
    let norm = |s: &str| s.trim().replace('/', "\\").to_lowercase();
    let (exe, module) = (norm(exe), norm(module));
    if module == exe || !module.ends_with(".dll") { return None; }
    let dir = exe.rsplit_once('\\').map(|(d, _)| d)?;
    if dir.is_empty() || !module.starts_with(&format!("{}\\", dir)) { return None; }
    if module.split('\\').any(|c| c == "..") { return None; }
    let name = module.rsplit('\\').next()?;
    if !in_system32(name) { return None; }
    Some(is_app_local_runtime(name))
}

/// One unsigned, system-named DLL loaded by a signed program from its own folder.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub pid:      u32,
    pub exe:      String,
    pub module:   String,
    pub severity: u8,
    pub runtime:  bool,
}

/// Scans programs' loaded modules off the UI thread. Fails quiet: a process
/// that can't be opened (elevated, another user, gone) yields nothing.
pub struct SideloadWorker {
    tx:      Option<Sender<(u32, String)>>,
    rx:      Option<Receiver<Vec<Finding>>>,
    scanned: HashSet<(u32, String)>,
    /// Module paths already reported this session.
    reported: HashSet<String>,
}

impl Default for SideloadWorker {
    fn default() -> Self { Self::new() }
}

impl SideloadWorker {
    pub fn new() -> Self {
        let (job_tx, job_rx) = mpsc::channel::<(u32, String)>();
        let (out_tx, out_rx) = mpsc::channel::<Vec<Finding>>();
        let ok = std::thread::Builder::new().name("sideload".into()).spawn(move || {
            // Signature verdicts per module path (a DLL shared by many
            // processes is verified once).
            let mut sigs: HashMap<String, bool> = HashMap::new();
            let sys32 = std::env::var("SystemRoot").map(|r| format!(r"{}\System32", r))
                .unwrap_or_else(|_| r"C:\Windows\System32".to_string());
            while let Ok((pid, exe)) = job_rx.recv() {
                let mut found = Vec::new();
                for m in ffi::modules(pid) {
                    let Some(runtime) = candidate(&exe, &m, |n| std::path::Path::new(&sys32).join(n).exists()) else { continue };
                    if sigs.len() > 4096 { sigs.clear(); }
                    let signed = *sigs.entry(m.to_lowercase())
                        .or_insert_with(|| ProcessResolver::check_signature(&m).0);
                    if !signed {
                        found.push(Finding { pid, exe: exe.clone(), module: m, runtime,
                                             severity: if runtime { SEV_RUNTIME } else { SEV_SIDELOAD } });
                    }
                }
                if out_tx.send(found).is_err() { break; }
            }
        }).is_ok();
        Self { tx: ok.then_some(job_tx), rx: ok.then_some(out_rx), scanned: HashSet::new(), reported: HashSet::new() }
    }

    /// Scan `pid` (running `exe`) once per session.
    pub fn request(&mut self, pid: u32, exe: &str) {
        if pid <= 4 || exe.trim().is_empty() { return; }
        // Full: start the set over. (It used to refuse every new process for
        // the rest of the session; `reported` still keeps findings to once each.)
        if self.scanned.len() >= MAX_SCANNED { self.scanned.clear(); }
        if !self.scanned.insert((pid, exe.to_lowercase())) { return; }
        if let Some(tx) = &self.tx { let _ = tx.send((pid, exe.to_string())); }
    }

    /// New findings (each module reported once per session).
    pub fn drain(&mut self) -> Vec<Finding> {
        let Some(rx) = &self.rx else { return Vec::new() };
        let mut out = Vec::new();
        while let Ok(batch) = rx.try_recv() {
            for f in batch {
                if self.reported.insert(f.module.to_lowercase()) { out.push(f); }
            }
        }
        out
    }
}

/// Full paths of every module loaded in `pid` (empty if it can't be read).
pub fn modules_of(pid: u32) -> Vec<String> { ffi::modules(pid) }

#[cfg(windows)]
mod ffi {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn CloseHandle(h: isize) -> i32;
        fn K32EnumProcessModulesEx(h: isize, mods: *mut isize, cb: u32, needed: *mut u32, filter: u32) -> i32;
        fn K32GetModuleFileNameExW(h: isize, module: isize, name: *mut u16, size: u32) -> u32;
    }

    /// Full paths of every module loaded in `pid` (empty if it can't be read).
    pub(super) fn modules(pid: u32) -> Vec<String> {
        const PROCESS_QUERY_INFORMATION: u32 = 0x0400;
        const PROCESS_VM_READ: u32 = 0x0010;
        const LIST_MODULES_ALL: u32 = 0x03;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid);
            if h == 0 { return Vec::new(); }
            let mut mods: Vec<isize> = vec![0; 512];
            let mut out = Vec::new();
            for _ in 0..3 {
                let mut needed: u32 = 0;
                let cb = (mods.len() * std::mem::size_of::<isize>()) as u32;
                if K32EnumProcessModulesEx(h, mods.as_mut_ptr(), cb, &mut needed, LIST_MODULES_ALL) == 0 { break; }
                let n = needed as usize / std::mem::size_of::<isize>();
                if n > mods.len() {
                    if n > 16_384 { break; }
                    mods = vec![0; n + 32];
                    continue;
                }
                for &m in &mods[..n] {
                    let mut buf = [0u16; 1024];
                    let len = K32GetModuleFileNameExW(h, m, buf.as_mut_ptr(), buf.len() as u32);
                    if len > 0 && (len as usize) < buf.len() {
                        out.push(String::from_utf16_lossy(&buf[..len as usize]));
                    }
                }
                break;
            }
            CloseHandle(h);
            out
        }
    }
}

#[cfg(not(windows))]
mod ffi {
    pub(super) fn modules(_pid: u32) -> Vec<String> { Vec::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(n: &str) -> bool { ["version.dll", "winhttp.dll", "dbghelp.dll", "vcruntime140.dll", "d3dcompiler_47.dll"].contains(&n) }

    #[test]
    fn only_system_named_dlls_beside_the_program_are_candidates() {
        let exe = r"C:\Users\a\AppData\Local\Tool\tool.exe";
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Tool\version.dll", sys), Some(false), "classic hijack");
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Tool\sub\WinHTTP.DLL", sys), Some(false), "below its folder, any case");
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Tool\vcruntime140.dll", sys), Some(true), "app-local runtime");
        // Not beside the program, not a system name, not a DLL, the exe itself.
        assert_eq!(candidate(exe, r"C:\Windows\System32\version.dll", sys), None);
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Other\version.dll", sys), None);
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\ToolBox\version.dll", sys), None, "sibling folder with a shared prefix");
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Tool\ffmpeg.dll", sys), None);
        assert_eq!(candidate(exe, exe, sys), None);
        assert_eq!(candidate(exe, r"C:\Users\a\AppData\Local\Tool\..\Tool\version.dll", sys), None);
    }

    #[test]
    fn runtimes_programs_carry_are_recognised() {
        for n in ["MSVCP140.dll", "vcruntime140_1.dll", "ucrtbase.dll", "api-ms-win-crt-runtime-l1-1-0.dll",
                  "D3DCompiler_47.dll", "vulkan-1.dll", "concrt140.dll"] {
            assert!(is_app_local_runtime(n), "{n}");
        }
        for n in ["version.dll", "winhttp.dll", "dbghelp.dll", "userenv.dll"] { assert!(!is_app_local_runtime(n), "{n}"); }
    }

    #[test]
    fn live_module_list_of_this_process() {
        let mods = ffi::modules(std::process::id());
        #[cfg(windows)]
        assert!(mods.iter().any(|m| m.to_ascii_lowercase().ends_with("kernel32.dll")), "{mods:?}");
        let _ = mods;
    }

    /// End to end with a real (harmless) sideload shape: Windows' own
    /// version.dll, copied beside a "program" with one byte of its DOS-stub
    /// text changed — it still loads, but no longer matches Windows' catalog,
    /// so it is unsigned. Loaded into this test process, the worker finds it.
    #[cfg(windows)]
    #[test]
    fn worker_finds_an_unsigned_system_named_dll_beside_the_program() {
        #[link(name = "kernel32")]
        extern "system" {
            fn LoadLibraryW(name: *const u16) -> isize;
            fn FreeLibrary(h: isize) -> i32;
        }
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let src = format!(r"{}\System32\version.dll", sys);
        let Ok(mut bytes) = std::fs::read(&src) else { return };
        let stub = b"This program cannot be run in DOS mode";
        let Some(at) = bytes.windows(stub.len()).take(512).position(|w| w == stub) else { return };
        bytes[at] = b't'; // "this program…" — code untouched, hash no longer Microsoft's
        let dir = std::env::temp_dir().join(format!("ts_sideload_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dll = dir.join("version.dll");
        std::fs::write(&dll, &bytes).unwrap();
        let wide: Vec<u16> = dll.to_string_lossy().encode_utf16().chain(std::iter::once(0)).collect();
        let h = unsafe { LoadLibraryW(wide.as_ptr()) };
        assert!(h != 0, "the patched copy still loads");
        assert!(!ProcessResolver::check_signature(&dll.to_string_lossy()).0, "and is unsigned");

        let mut w = SideloadWorker::new();
        let host = dir.join("host.exe").to_string_lossy().into_owned();
        w.request(std::process::id(), &host);
        let mut found = Vec::new();
        for _ in 0..500 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            found = w.drain();
            if !found.is_empty() { break; }
        }
        unsafe { FreeLibrary(h); }
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].module.to_ascii_lowercase().ends_with(r"\version.dll"));
        assert_eq!((found[0].severity, found[0].runtime), (SEV_SIDELOAD, false));
        assert!(w.drain().is_empty(), "reported once");
    }

    #[test]
    fn worker_scans_once_and_reports_nothing_for_a_clean_process() {
        let mut w = SideloadWorker::new();
        let me = std::env::current_exe().unwrap().to_string_lossy().into_owned();
        w.request(std::process::id(), &me);
        w.request(std::process::id(), &me); // deduped
        assert_eq!(w.scanned.len(), 1);
        let mut got = None;
        for _ in 0..300 {
            std::thread::sleep(std::time::Duration::from_millis(10));
            if let Some(rx) = &w.rx { if let Ok(b) = rx.try_recv() { got = Some(b); break; } }
        }
        assert_eq!(got, Some(Vec::new()), "the test binary loads no system-named DLL from its own folder");
    }
}
