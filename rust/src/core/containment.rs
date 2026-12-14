//! FREEZE / THAW — reversible containment (INTELLIGENCE_BATCH2_PLAN A1).
//!
//! Ending a program is final: unsaved work is lost and the evidence in its
//! memory goes with it. FREEZE stops the bleeding instead, and every part of
//! it can be undone:
//!
//! 1. the process is **suspended** (`NtSuspendProcess`, the ntdll export
//!    Process Explorer's "Suspend" uses) — it stops running, nothing is lost;
//! 2. its executable is put in a **network jail** — two per-program firewall
//!    rules, in and out (issued by the app through the firewall worker).
//!
//! THAW resumes it and lifts the jail. Every freeze carries an **auto-thaw**
//! time chosen by the user (10 min / 30 min / 2 h / until thawed), so a
//! forgotten freeze can't lock anyone out of a program they need; a warning
//! is raised a minute before. The list is persisted (`data/frozen.json`):
//! quitting with programs frozen asks first, and anything still suspended
//! after a crash or restart shows up again with THAW. A PID is only ever
//! thawed if it is still the same process (its start time matches).
//!
//! Protected Windows programs, PID ≤ 4 and ThoughtSlayer itself are refused
//! by the caller (one list: `action_center::is_protected_process`).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const DEFAULT_FREEZE_MINUTES: u32 = 30;
/// Choices offered for auto-thaw (0 = until thawed by hand).
pub const FREEZE_CHOICES: [u32; 4] = [10, 30, 120, 0];
pub const WARN_BEFORE_SECS: f64 = 60.0;
const MAX_FROZEN: usize = 64;

/// One frozen program.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Frozen {
    pub pid:       u32,
    pub name:      String,
    pub path:      String,
    /// UNIX seconds.
    pub since:     f64,
    /// Auto-thaw time (None = until thawed by hand).
    #[serde(default)]
    pub until:     Option<f64>,
    /// Process start time — guards against PID reuse.
    #[serde(default)]
    pub start:     Option<f64>,
    /// The network jail rules are in place.
    #[serde(default)]
    pub jailed:    bool,
    /// Currently suspended (false after "keep jailed, resume" or a failed
    /// suspend that still got a jail).
    #[serde(default)]
    pub suspended: bool,
    #[serde(default)]
    pub warned:    bool,
}

impl Frozen {
    /// "auto-thaw in 24 min" / "until you thaw it".
    pub fn remaining(&self, now: f64) -> String {
        match self.until {
            None => "until you thaw it".into(),
            Some(t) if t <= now => "thawing now".into(),
            Some(t) => {
                let m = ((t - now) / 60.0).ceil() as u64;
                if m >= 90 { format!("auto-thaw in {} h", (m as f64 / 60.0).round() as u64) }
                else { format!("auto-thaw in {} min", m) }
            }
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
struct FrozenFile {
    #[serde(default)]
    frozen: Vec<Frozen>,
}

pub struct Freezer {
    path:  PathBuf,
    list:  Vec<Frozen>,
    dirty: bool,
}

impl Freezer {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("frozen.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let list = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<FrozenFile>(&t) {
                Ok(f) => f.frozen,
                Err(_) => { let _ = crate::utils::fsx::quarantine(&path); Vec::new() }
            },
            Err(_) => Vec::new(),
        };
        Self { path, list, dirty: false }
    }

    pub fn list(&self) -> &[Frozen] { &self.list }
    pub fn is_empty(&self) -> bool { self.list.is_empty() }
    pub fn get(&self, pid: u32) -> Option<&Frozen> { self.list.iter().find(|f| f.pid == pid) }
    pub fn suspended_count(&self) -> usize { self.list.iter().filter(|f| f.suspended).count() }

    /// PIDs currently suspended (for row badges).
    pub fn frozen_pids(&self) -> HashSet<u32> {
        self.list.iter().filter(|f| f.suspended).map(|f| f.pid).collect()
    }

    /// Suspend `pid` and record it. `minutes` = 0 → until thawed by hand.
    pub fn freeze(&mut self, pid: u32, name: &str, path: &str, start: Option<f64>, minutes: u32, now: f64) -> Result<(), String> {
        if self.list.iter().any(|f| f.pid == pid && f.suspended) { return Err("already frozen".into()); }
        if self.list.len() >= MAX_FROZEN { return Err(format!("{} programs are already frozen \u{2014} thaw some first", MAX_FROZEN)); }
        sys::suspend(pid)?;
        self.list.retain(|f| f.pid != pid);
        self.list.push(Frozen {
            pid, name: name.to_string(), path: path.to_string(), since: now,
            until: (minutes > 0).then(|| now + minutes as f64 * 60.0),
            start, jailed: false, suspended: true, warned: false,
        });
        self.dirty = true;
        Ok(())
    }

    /// Resume `pid` and forget it. A process that already exited is simply
    /// forgotten (Ok). The caller lifts the jail for the returned entry.
    /// Move a frozen program's auto-thaw by `secs` (negative = sooner). A
    /// program frozen "until you thaw it" is left as it is. Returns the new time.
    pub fn shift_thaw(&mut self, pid: u32, secs: f64, now: f64) -> Option<f64> {
        let f = self.list.iter_mut().find(|f| f.pid == pid)?;
        let t = f.until?;
        let nt = (t + secs).max(now + 60.0);
        f.until = Some(nt);
        f.warned = false;
        self.dirty = true;
        Some(nt)
    }

    pub fn thaw(&mut self, pid: u32) -> Result<Frozen, String> {
        let i = self.list.iter().position(|f| f.pid == pid).ok_or("not frozen")?;
        let f = self.list[i].clone();
        if f.suspended {
            if let Err(e) = sys::resume(pid) {
                if sys::is_running(pid) { return Err(e); }
            }
        }
        self.list.remove(i);
        self.dirty = true;
        Ok(f)
    }

    /// The program was ended: it is no longer paused, so nothing may ever
    /// resume this PID (Windows reuses it). Forgotten, unless its jail is
    /// still in place for the user to lift.
    pub fn forget_pid(&mut self, pid: u32) {
        let before = self.list.len();
        for f in self.list.iter_mut().filter(|f| f.pid == pid) {
            if f.suspended { f.suspended = false; self.dirty = true; }
        }
        self.list.retain(|f| f.pid != pid || f.jailed);
        if self.list.len() != before { self.dirty = true; }
    }

    /// Mark the jail state for every entry running `path`.
    pub fn set_jailed(&mut self, path: &str, jailed: bool) {
        for f in self.list.iter_mut().filter(|f| f.path.eq_ignore_ascii_case(path)) {
            if f.jailed != jailed { f.jailed = jailed; self.dirty = true; }
        }
    }

    /// Entries whose auto-thaw time has come.
    pub fn due(&self, now: f64) -> Vec<u32> {
        self.list.iter().filter(|f| f.until.map_or(false, |t| now >= t)).map(|f| f.pid).collect()
    }

    /// Entries a minute from auto-thaw that haven't been warned about yet.
    pub fn take_warnings(&mut self, now: f64) -> Vec<Frozen> {
        let mut out = Vec::new();
        for f in self.list.iter_mut() {
            if let Some(t) = f.until {
                if !f.warned && t - now <= WARN_BEFORE_SECS && t > now {
                    f.warned = true;
                    out.push(f.clone());
                }
            }
        }
        if !out.is_empty() { self.dirty = true; }
        out
    }

    /// On start, on every housekeeping tick and before a thaw: forget
    /// entries whose process is gone or whose PID now belongs to another
    /// process (start time differs) — unless their jail is still in place,
    /// which the user must be able to lift.
    /// `start_of` reads a PID's start time; `gone` says Windows has no such
    /// process. A start time that can't be read from a process that is still
    /// there (access refused) keeps the entry: forgetting it would leave the
    /// program paused with no way to thaw it.
    pub fn reconcile(&mut self, start_of: impl Fn(u32) -> Option<f64>, gone: impl Fn(u32) -> bool) {
        let before = self.list.len();
        let mut flipped = false;
        self.list.retain_mut(|f| {
            let same = match (f.start, start_of(f.pid)) {
                (Some(a), Some(b)) => (a - b).abs() < 2.0,
                (None, Some(_)) => true,
                (_, None) => !gone(f.pid),
            };
            if !same && f.suspended { f.suspended = false; flipped = true; }
            same || f.jailed
        });
        if flipped || self.list.len() != before { self.dirty = true; }
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        self.persist();
    }

    pub fn flush(&self) { self.persist(); }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        let file = FrozenFile { frozen: self.list.clone() };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }

    #[cfg(test)]
    fn insert_for_test(&mut self, f: Frozen) { self.list.push(f); }
}

// ── OS calls ───────────────────────────────────────────────────────

/// Is `pid` still a running process (not exited)?
pub fn is_running(pid: u32) -> bool { sys::is_running(pid) }

/// Has `pid` certainly exited (no such process, or an exit code)? False when
/// Windows only refuses to say.
pub fn is_gone(pid: u32) -> bool { sys::is_gone(pid) }

#[cfg(windows)]
mod sys {
    type Handle = isize;
    const PROCESS_SUSPEND_RESUME: u32 = 0x0800;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const STILL_ACTIVE: u32 = 259;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
        fn GetExitCodeProcess(h: Handle, code: *mut u32) -> i32;
        fn GetModuleHandleW(name: *const u16) -> Handle;
        fn GetProcAddress(module: Handle, name: *const u8) -> usize;
        fn GetLastError() -> u32;
    }

    type NtProc = unsafe extern "system" fn(Handle) -> i32;

    /// NtSuspendProcess / NtResumeProcess, looked up at run time (ntdll is
    /// always loaded) so no import library is needed.
    fn nt(name: &[u8]) -> Option<NtProc> {
        let module: Vec<u16> = "ntdll.dll".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let m = GetModuleHandleW(module.as_ptr());
            if m == 0 { return None; }
            let p = GetProcAddress(m, name.as_ptr());
            if p == 0 { None } else { Some(std::mem::transmute::<usize, NtProc>(p)) }
        }
    }

    fn call(pid: u32, fname: &[u8], verb: &str) -> Result<(), String> {
        let f = nt(fname).ok_or_else(|| format!("{} isn't available on this Windows", verb))?;
        unsafe {
            let h = OpenProcess(PROCESS_SUSPEND_RESUME, 0, pid);
            if h == 0 {
                let e = GetLastError();
                return Err(match e {
                    5 => "Windows refused (it needs Administrator, or it's a protected process)".into(),
                    87 => "that program is no longer running".into(),
                    _ => format!("couldn't open the program (error {})", e),
                });
            }
            let st = f(h);
            CloseHandle(h);
            if st == 0 { Ok(()) } else { Err(format!("{} failed (status 0x{:08X})", verb, st as u32)) }
        }
    }

    pub fn suspend(pid: u32) -> Result<(), String> { call(pid, b"NtSuspendProcess\0", "suspend") }
    pub fn resume(pid: u32) -> Result<(), String> { call(pid, b"NtResumeProcess\0", "resume") }

    pub fn is_running(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 { return false; }
            let mut code = 0u32;
            let ok = GetExitCodeProcess(h, &mut code) != 0 && code == STILL_ACTIVE;
            CloseHandle(h);
            ok
        }
    }

    pub fn is_gone(pid: u32) -> bool {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h == 0 { return GetLastError() == 87; } // ERROR_INVALID_PARAMETER: no such PID
            let mut code = 0u32;
            let exited = GetExitCodeProcess(h, &mut code) != 0 && code != STILL_ACTIVE;
            CloseHandle(h);
            exited
        }
    }
}

#[cfg(not(windows))]
mod sys {
    pub fn suspend(_pid: u32) -> Result<(), String> { Err("needs Windows".into()) }
    pub fn resume(_pid: u32) -> Result<(), String> { Err("needs Windows".into()) }
    pub fn is_running(_pid: u32) -> bool { false }
    pub fn is_gone(_pid: u32) -> bool { false }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod shift_tests {
    use super::*;

    #[test]
    fn the_auto_thaw_moves_but_never_into_the_past() {
        let mut f = Freezer { path: std::env::temp_dir().join("ts_freezer_shift.json"), list: Vec::new(), dirty: false };
        f.list.push(Frozen { pid: 5, name: "x".into(), path: String::new(), since: 0.0, until: Some(1000.0),
                             start: None, jailed: false, suspended: true, warned: true });
        f.list.push(Frozen { pid: 6, name: "y".into(), path: String::new(), since: 0.0, until: None,
                             start: None, jailed: false, suspended: true, warned: false });
        assert_eq!(f.shift_thaw(5, 1800.0, 500.0), Some(2800.0));
        assert!(!f.get(5).unwrap().warned, "a new warning is due before the new time");
        assert_eq!(f.shift_thaw(5, -10_000.0, 500.0), Some(560.0), "never sooner than a minute from now");
        assert_eq!(f.shift_thaw(6, 1800.0, 500.0), None, "until-you-thaw-it stays that way");
        assert_eq!(f.shift_thaw(7, 1800.0, 500.0), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fz(pid: u32, until: Option<f64>) -> Frozen {
        Frozen { pid, name: format!("p{pid}.exe"), path: format!(r"C:\x\p{pid}.exe"), since: 0.0, until,
                 start: Some(100.0), jailed: false, suspended: true, warned: false }
    }

    fn freezer() -> Freezer {
        Freezer { path: std::env::temp_dir().join("ts_frozen_unused.json"), list: Vec::new(), dirty: false }
    }

    #[test]
    fn auto_thaw_is_due_and_warned_once() {
        let mut f = freezer();
        f.insert_for_test(fz(10, Some(1000.0)));
        f.insert_for_test(fz(11, None));
        assert!(f.due(999.0).is_empty());
        assert_eq!(f.due(1000.0), vec![10]);
        assert!(f.take_warnings(900.0).is_empty(), "too early");
        assert_eq!(f.take_warnings(950.0).len(), 1);
        assert!(f.take_warnings(960.0).is_empty(), "warned once");
        assert_eq!(f.list()[0].remaining(940.0), "auto-thaw in 1 min");
        assert_eq!(f.list()[1].remaining(0.0), "until you thaw it");
        assert_eq!(fz(1, Some(8000.0)).remaining(0.0), "auto-thaw in 2 h");
        assert_eq!(f.frozen_pids(), [10, 11].into_iter().collect());
    }

    #[test]
    fn reconcile_forgets_reused_pids_but_keeps_jails_to_lift() {
        let mut f = freezer();
        f.insert_for_test(fz(10, None));                     // same process still there
        f.insert_for_test(fz(11, None));                     // PID reused (different start)
        let mut j = fz(12, None); j.jailed = true;           // gone, but its jail remains
        f.insert_for_test(j);
        f.insert_for_test(fz(13, None));                     // gone
        f.reconcile(|pid| match pid { 10 => Some(100.5), 11 => Some(5000.0), _ => None }, |_| true);
        let pids: Vec<u32> = f.list().iter().map(|x| x.pid).collect();
        assert_eq!(pids, vec![10, 12]);
        assert!(f.get(10).unwrap().suspended);
        assert!(!f.get(12).unwrap().suspended, "nothing to resume, only a jail to lift");
        // A kept jail whose program ended is saved as no longer paused.
        let mut g = freezer();
        let mut j = fz(20, None); j.jailed = true;
        g.insert_for_test(j);
        g.reconcile(|_| None, |_| true);
        assert!(g.dirty, "the flip to not-paused is written to disk");
    }

    #[test]
    fn reconcile_keeps_a_paused_program_it_may_not_read() {
        let mut f = freezer();
        f.insert_for_test(fz(10, None));
        // Start time unreadable (access refused) but the process is there.
        f.reconcile(|_| None, |_| false);
        assert!(f.get(10).map_or(false, |x| x.suspended), "still paused: must stay thawable");
    }

    #[test]
    fn an_ended_program_is_never_resumed() {
        let mut f = freezer();
        f.insert_for_test(fz(10, Some(1000.0)));
        let mut j = fz(11, None); j.jailed = true;
        f.insert_for_test(j);
        f.forget_pid(10);
        f.forget_pid(11);
        assert!(f.get(10).is_none(), "no jail: forgotten");
        assert!(f.due(5000.0).is_empty(), "no auto-thaw left to resume a reused PID");
        assert!(!f.get(11).unwrap().suspended, "kept only so its jail can be lifted");
        assert!(f.frozen_pids().is_empty());
    }

    #[test]
    fn jail_state_and_persistence() {
        let dir = std::env::temp_dir().join(format!("ts_frozen_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        {
            let mut f = Freezer::new(&dir);
            f.insert_for_test(fz(10, Some(5.0)));
            f.set_jailed(r"c:\X\P10.EXE", true);
            assert!(f.get(10).unwrap().jailed, "path match is case-insensitive");
            f.flush();
        }
        let f2 = Freezer::new(&dir);
        assert_eq!(f2.list().len(), 1);
        assert!(f2.get(10).unwrap().jailed);
        fs::write(dir.join("frozen.json"), b"[broken").unwrap();
        assert!(Freezer::new(&dir).is_empty());
        assert!(!dir.join("frozen.json").exists(), "moved aside");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Suspends and resumes a real child process (a sleeping PowerShell-free
    /// `ping` to localhost), then cleans up.
    #[cfg(windows)]
    #[test]
    fn freezes_and_thaws_a_real_process() {
        let mut child = match std::process::Command::new("ping").args(["-n", "30", "127.0.0.1"])
            .stdout(std::process::Stdio::null()).spawn() {
            Ok(c) => c,
            Err(_) => return, // no ping on this host: nothing to test against
        };
        let pid = child.id();
        let mut f = freezer();
        f.freeze(pid, "PING.EXE", "", None, 10, 0.0).expect("suspend own child");
        assert!(f.freeze(pid, "PING.EXE", "", None, 10, 0.0).is_err(), "already frozen");
        assert_eq!(f.suspended_count(), 1);
        let t = f.thaw(pid).expect("resume");
        assert_eq!(t.pid, pid);
        assert!(f.is_empty());
        assert!(f.thaw(pid).is_err(), "not frozen any more");
        let _ = child.kill();
        let _ = child.wait();
    }
}
