//! Intent attribution — was anyone using the program when it connected?
//! (INTELLIGENCE_BATCH2 C6)
//!
//! A connection a person caused (typing an address, clicking "sync") and one
//! a program made by itself look identical on the wire. The difference is
//! context only this machine has: which program was in front, and whether
//! the keyboard or mouse had just been used. That answers a question the
//! evidence ledger couldn't: *did you ask for this?*
//!
//! - The sniffer's existing poll calls `sample()` (no extra wake-ups): the
//!   foreground window's program, and `GetLastInputInfo`'s last-input tick.
//!   When input happened since the last sample, it is credited to the
//!   program in front — by PID *and* by name, because a browser's window
//!   belongs to one process while its network service (same exe) makes the
//!   connections. Store apps sit behind ApplicationFrameHost.exe; the real
//!   app is found among its child windows.
//! - `judge(pid, name, at)`: `UserDriven` if that program had your input
//!   within `WINDOW_BEFORE` seconds before the connection appeared (plus the
//!   sniffer's own lag), `Autonomous` otherwise, `Unknown` before the
//!   sampler was running.
//!
//! Local only. Nothing about *what* was typed is read — only *when*.

use std::collections::HashMap;
use std::sync::Mutex;

/// Input this long before a connection appeared still counts as asking for it.
pub const WINDOW_BEFORE: f64 = 3.0;
/// The sniffer sees a connection up to one poll (≤ 0.5 s) after it opened.
pub const WINDOW_AFTER: f64 = 0.6;
/// Interactions older than this are forgotten.
const KEEP_SECS: f64 = 600.0;
const MAX_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Intent {
    /// Opened before the sampler could see (e.g. at start-up).
    #[default]
    Unknown,
    /// You were using this program just then.
    UserDriven,
    /// Nobody was using it: it acted on its own.
    Autonomous,
}

/// Who had the user's input, when (UNIX seconds). Pure; the global below
/// feeds it from the OS.
#[derive(Debug, Default)]
pub struct IntentState {
    by_pid:  HashMap<u32, f64>,
    by_name: HashMap<String, f64>,
    /// First sample (UNIX seconds); None = never sampled.
    since:   Option<f64>,
}

impl IntentState {
    /// The sampler is running (called on every sample, input or not).
    pub fn tick(&mut self, now: f64) {
        if self.since.is_none() { self.since = Some(now); }
    }

    /// Input at `at` went to the program `pid` / `name` (name may be empty
    /// when Windows won't name it).
    pub fn record(&mut self, pid: u32, name: &str, at: f64) {
        if pid == 0 { return; }
        let e = self.by_pid.entry(pid).or_insert(at);
        if at > *e { *e = at; }
        if !name.is_empty() {
            let e = self.by_name.entry(name.to_ascii_lowercase()).or_insert(at);
            if at > *e { *e = at; }
        }
        if self.by_pid.len() + self.by_name.len() > MAX_ENTRIES * 2 {
            self.by_pid.retain(|_, t| at - *t < KEEP_SECS);
            self.by_name.retain(|_, t| at - *t < KEEP_SECS);
            // Still too many (a very busy minute): keep the newest.
            for m in [&mut self.by_pid as &mut dyn Prune, &mut self.by_name as &mut dyn Prune] { m.keep_newest(MAX_ENTRIES); }
        }
    }

    /// When the user last gave this program input (UNIX), if within memory.
    pub fn last_input(&self, pid: u32, name: &str) -> Option<f64> {
        let a = self.by_pid.get(&pid).copied();
        let b = if name.is_empty() { None } else { self.by_name.get(&name.to_ascii_lowercase()).copied() };
        match (a, b) { (Some(x), Some(y)) => Some(x.max(y)), (x, y) => x.or(y) }
    }

    /// Did this program have the user's input just before `at`?
    pub fn judge(&self, pid: u32, name: &str, at: f64) -> Intent {
        match self.since {
            Some(s) if s <= at - WINDOW_BEFORE => {}
            _ => return Intent::Unknown,
        }
        let hit = |t: Option<&f64>| t.map_or(false, |&t| t >= at - WINDOW_BEFORE && t <= at + WINDOW_AFTER);
        if hit(self.by_pid.get(&pid)) || (!name.is_empty() && hit(self.by_name.get(&name.to_ascii_lowercase()))) {
            Intent::UserDriven
        } else {
            Intent::Autonomous
        }
    }
}

trait Prune { fn keep_newest(&mut self, n: usize); }
impl<K: Clone + std::hash::Hash + Eq> Prune for HashMap<K, f64> {
    fn keep_newest(&mut self, n: usize) {
        if self.len() <= n { return; }
        let mut v: Vec<(K, f64)> = self.iter().map(|(k, t)| (k.clone(), *t)).collect();
        v.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap_or(std::cmp::Ordering::Equal));
        v.truncate(n);
        *self = v.into_iter().collect();
    }
}

static STATE: Mutex<Option<IntentState>> = Mutex::new(None);
/// Sampler memory (sniffer thread only): last input tick seen, and the
/// foreground program cached by window (resolving it costs an OpenProcess).
static SAMPLER: Mutex<(u32, isize, u32, String)> = Mutex::new((0, 0, 0, String::new()));

/// One sample of "who has the user's input" — call from a poll loop.
pub fn sample(now: f64) {
    let Some((tick_now, last_input)) = ffi::input_ticks() else { return };
    let mut s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let st = s.get_or_insert_with(IntentState::default);
    st.tick(now);
    let mut sm = SAMPLER.lock().unwrap_or_else(|e| e.into_inner());
    if sm.0 == last_input { return; } // no input since the last sample
    sm.0 = last_input;
    // When the input happened, in UNIX seconds (tick counts wrap every 49 days).
    // An old input keeps its true (old) time and simply falls outside the window.
    let at = now - tick_now.wrapping_sub(last_input) as f64 / 1000.0;
    let hwnd = ffi::foreground();
    if hwnd == 0 { return; }
    if sm.1 != hwnd {
        let (pid, name) = ffi::program_of_window(hwnd);
        sm.1 = hwnd;
        sm.2 = pid;
        sm.3 = name;
    }
    let (pid, name) = (sm.2, sm.3.clone());
    drop(sm);
    st.record(pid, &name, at);
}

/// Seconds since the last keyboard or mouse input anywhere on this PC
/// (GetLastInputInfo; None when Windows won't say).
pub fn idle_secs() -> Option<f64> {
    let (now, last) = ffi::input_ticks()?;
    Some(now.wrapping_sub(last) as f64 / 1000.0)
}

/// When the user last gave `pid` / `name` input (UNIX; None = not in the
/// last 10 minutes, or the sampler isn't running).
pub fn last_input(pid: u32, name: &str) -> Option<f64> {
    let s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    s.as_ref().and_then(|st| st.last_input(pid, name))
}

/// Was the user driving `pid` / `name` when a connection appeared at `at`?
pub fn judge(pid: u32, name: &str, at: f64) -> Intent {
    let s = STATE.lock().unwrap_or_else(|e| e.into_inner());
    s.as_ref().map_or(Intent::Unknown, |st| st.judge(pid, name, at))
}

#[cfg(windows)]
mod ffi {
    type Hwnd = isize;

    #[repr(C)]
    struct LastInputInfo { cb_size: u32, dw_time: u32 }

    #[link(name = "user32")]
    extern "system" {
        fn GetForegroundWindow() -> Hwnd;
        fn GetWindowThreadProcessId(hwnd: Hwnd, pid: *mut u32) -> u32;
        fn GetLastInputInfo(info: *mut LastInputInfo) -> i32;
        fn EnumChildWindows(parent: Hwnd, cb: extern "system" fn(Hwnd, isize) -> i32, lparam: isize) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetTickCount() -> u32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> isize;
        fn QueryFullProcessImageNameW(h: isize, flags: u32, name: *mut u16, size: *mut u32) -> i32;
        fn CloseHandle(h: isize) -> i32;
    }

    /// (tick now, tick of the last keyboard/mouse input), both GetTickCount ms.
    pub(super) fn input_ticks() -> Option<(u32, u32)> {
        let mut li = LastInputInfo { cb_size: std::mem::size_of::<LastInputInfo>() as u32, dw_time: 0 };
        unsafe {
            if GetLastInputInfo(&mut li) == 0 { return None; }
            Some((GetTickCount(), li.dw_time))
        }
    }

    pub(super) fn foreground() -> Hwnd { unsafe { GetForegroundWindow() } }

    fn pid_of(hwnd: Hwnd) -> u32 {
        let mut pid = 0u32;
        unsafe { GetWindowThreadProcessId(hwnd, &mut pid); }
        pid
    }

    fn exe_name(pid: u32) -> String {
        unsafe {
            let h = OpenProcess(0x1000 /* QUERY_LIMITED_INFORMATION */, 0, pid);
            if h == 0 { return String::new(); }
            let mut buf = [0u16; 1024];
            let mut n = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n);
            CloseHandle(h);
            if ok == 0 { return String::new(); }
            let path = String::from_utf16_lossy(&buf[..n as usize]);
            path.rsplit('\\').next().unwrap_or("").to_string()
        }
    }

    /// Child window of an ApplicationFrameHost frame owned by another
    /// process: the Store app actually in front.
    extern "system" fn find_app(hwnd: Hwnd, lparam: isize) -> i32 {
        let (frame_pid, out) = unsafe { &mut *(lparam as *mut (u32, u32)) };
        let pid = pid_of(hwnd);
        if pid != 0 && pid != *frame_pid { *out = pid; return 0; }
        1
    }

    /// (pid, exe name) of the program a window belongs to.
    pub(super) fn program_of_window(hwnd: Hwnd) -> (u32, String) {
        let pid = pid_of(hwnd);
        let name = exe_name(pid);
        if name.eq_ignore_ascii_case("ApplicationFrameHost.exe") {
            let mut ctx: (u32, u32) = (pid, 0);
            unsafe { EnumChildWindows(hwnd, find_app, &mut ctx as *mut (u32, u32) as isize); }
            if ctx.1 != 0 { return (ctx.1, exe_name(ctx.1)); }
        }
        (pid, name)
    }
}

#[cfg(not(windows))]
mod ffi {
    pub(super) fn input_ticks() -> Option<(u32, u32)> { None }
    pub(super) fn foreground() -> isize { 0 }
    pub(super) fn program_of_window(_h: isize) -> (u32, String) { (0, String::new()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_to_a_program_makes_its_next_connection_user_driven() {
        let mut s = IntentState::default();
        assert_eq!(s.judge(10, "chrome.exe", 100.0), Intent::Unknown, "never sampled");
        s.tick(50.0);
        s.record(10, "chrome.exe", 98.5);
        assert_eq!(s.judge(10, "chrome.exe", 100.0), Intent::UserDriven);
        // A browser's network service is another process with the same exe.
        assert_eq!(s.judge(99, "Chrome.EXE", 100.0), Intent::UserDriven, "matched by program name");
        // Too long ago, or another program.
        assert_eq!(s.judge(10, "chrome.exe", 110.0), Intent::Autonomous);
        assert_eq!(s.judge(20, "updater.exe", 100.0), Intent::Autonomous);
        // Input slightly after the sniffer noticed still counts (poll lag).
        s.record(30, "code.exe", 100.4);
        assert_eq!(s.judge(30, "code.exe", 100.0), Intent::UserDriven);
        // Connections from before the sampler could have seen input: unknown.
        assert_eq!(s.judge(10, "chrome.exe", 51.0), Intent::Unknown);
    }

    #[test]
    fn last_input_is_the_newest_by_pid_or_name() {
        let mut s = IntentState::default();
        s.tick(0.0);
        assert_eq!(s.last_input(7, "rec.exe"), None);
        s.record(7, "rec.exe", 10.0);
        s.record(8, "REC.exe", 20.0);
        assert_eq!(s.last_input(7, "rec.exe"), Some(20.0), "the program name's newer input counts");
        assert_eq!(s.last_input(7, ""), Some(10.0));
        assert_eq!(s.last_input(9, "other.exe"), None);
    }

    #[test]
    fn memory_is_bounded() {
        let mut s = IntentState::default();
        s.tick(0.0);
        for k in 0..2000u32 { s.record(k + 1, &format!("p{}.exe", k), k as f64); }
        assert!(s.by_pid.len() <= MAX_ENTRIES * 2 && s.by_name.len() <= MAX_ENTRIES * 2);
        assert_eq!(s.judge(2000, "p1999.exe", 1999.5), Intent::UserDriven, "newest kept");
    }

    /// Diagnostic (run with --ignored --nocapture): who is in front right now
    /// and how long ago the last input was. Reads only; injects nothing.
    #[test]
    #[ignore]
    fn live_foreground_prints() {
        let Some((now_tick, last)) = ffi::input_ticks() else { eprintln!("no input info"); return };
        let (pid, name) = ffi::program_of_window(ffi::foreground());
        eprintln!("foreground: {} (pid {}), last input {:.1}s ago", name, pid,
                  now_tick.wrapping_sub(last) as f64 / 1000.0);
    }

    #[test]
    fn live_sampler_reads_the_desktop() {
        // Works from any thread in an interactive session; on a headless
        // runner there may be no input info — then sample() is a no-op.
        if ffi::input_ticks().is_none() { return; }
        sample(1_000_000.0);
        let st = STATE.lock().unwrap();
        assert!(st.as_ref().map_or(false, |s| s.since.is_some()), "sampler marked itself running");
    }
}
