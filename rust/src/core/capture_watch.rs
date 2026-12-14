//! Camera and microphone watch (INTELLIGENCE_BATCH3_PLAN P4, ATT&CK T1123
//! "Audio Capture" / T1125 "Video Capture").
//!
//! Windows records which program uses the microphone or camera, and when, in
//! `HKCU\…\CapabilityAccessManager\ConsentStore\{microphone,webcam}` (a
//! machine-wide twin lives under HKLM): `NonPackaged\<exe path with '\' as
//! '#'>` for desktop programs, `<PackageFamilyName>` for Store apps, each with
//! `LastUsedTimeStart` / `LastUsedTimeStop` FILETIMEs — in use while Stop is 0
//! or older than Start (layout read live on 2026-09-26). Nobody looks at it.
//!
//! - **A live chip** (status bar) says who is using the microphone or camera,
//!   only while it happens. Truth, with no alert.
//! - **The alert (LISTENING)** needs all of: the capability is in use; the
//!   same program is **uploading** (≥ 20 KB/s over 10 s, ETW bytes); it has
//!   **no visible window**; **you haven't touched it** for 5 minutes; and it
//!   isn't a signed call/streaming app (a fresh download or an unsigned
//!   program gets no such pass). Stalkerware runs hidden and sends; a call
//!   shows a window, and a voice-only call sends less than the threshold.
//!
//! Idle cost is near zero: the worker waits on `RegNotifyChangeKeyValue` and
//! re-reads the store every 2 s (the notification alone misses camera starts
//! on Windows 11 — seen live). Each read checks that a desktop program in use
//! is still running (a crashed program never writes its Stop time); the
//! process list is taken only then.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Capability {
    Microphone,
    Camera,
}

impl Capability {
    pub fn label(self) -> &'static str {
        match self { Capability::Microphone => "microphone", Capability::Camera => "camera" }
    }
    pub fn tag(self) -> &'static str {
        match self { Capability::Microphone => "MIC", Capability::Camera => "CAM" }
    }
    pub fn technique(self) -> &'static str {
        match self { Capability::Microphone => "T1123", Capability::Camera => "T1125" }
    }
}

/// A capability in use right now.
#[derive(Debug, Clone, PartialEq)]
pub struct InUse {
    pub cap:      Capability,
    /// Desktop program: its exe path. Store app: its package family name.
    pub app:      String,
    pub packaged: bool,
    /// When it started (UNIX).
    pub since:    f64,
}

impl InUse {
    /// "Discord.exe" / "Microsoft.WindowsCamera".
    pub fn display(&self) -> String {
        if self.packaged { self.app.split('_').next().unwrap_or(&self.app).to_string() }
        else { self.app.rsplit('\\').next().unwrap_or(&self.app).to_string() }
    }
}

/// `C:#Program Files#x#y.exe` → `C:\Program Files\x\y.exe`.
pub fn unmangle(key: &str) -> String { key.replace('#', "\\") }

/// FILETIME (100-ns since 1601) → UNIX seconds; 0 = never.
pub fn filetime_to_unix(ft: u64) -> Option<f64> {
    (ft != 0).then(|| ft as f64 / 1e7 - 11_644_473_600.0)
}

/// The in-use rule: started, and not stopped since.
pub fn in_use(start: u64, stop: u64) -> bool { start != 0 && (stop == 0 || start > stop) }

// ── Upload meter (only for programs using a capability) ────────────

pub const UPLOAD_WINDOW_SECS: i64 = 10;
pub const UPLOAD_MIN_AVG_BPS: u64 = 20 * 1024;
pub const UPLOAD_MIN_ACTIVE_SECS: usize = 6;
const MAX_METERED: usize = 64;

#[derive(Debug, Default)]
pub struct UploadMeter {
    pids: HashMap<u32, VecDeque<(i64, u64)>>,
}

impl UploadMeter {
    pub fn new() -> Self { Self::default() }

    pub fn observe(&mut self, pid: u32, tx: u64, now: f64) {
        if tx == 0 { return; }
        let sec = now.floor() as i64;
        if !self.pids.contains_key(&pid) && self.pids.len() >= MAX_METERED { return; }
        let q = self.pids.entry(pid).or_default();
        match q.back_mut() {
            Some(b) if b.0 == sec => b.1 = b.1.saturating_add(tx),
            _ => q.push_back((sec, tx)),
        }
        while q.front().map_or(false, |b| b.0 <= sec - UPLOAD_WINDOW_SECS) { q.pop_front(); }
    }

    /// (average bytes/s, active seconds) over the window, if it's an upload.
    pub fn upload(&self, pid: u32, now: f64) -> Option<(u64, usize)> {
        let q = self.pids.get(&pid)?;
        let from = now.floor() as i64 - UPLOAD_WINDOW_SECS;
        let (mut tx, mut active) = (0u64, 0usize);
        for &(_, t) in q.iter().filter(|(s, _)| *s > from) {
            tx = tx.saturating_add(t);
            if t >= 1024 { active += 1; }
        }
        let avg = tx / UPLOAD_WINDOW_SECS as u64;
        (avg >= UPLOAD_MIN_AVG_BPS && active >= UPLOAD_MIN_ACTIVE_SECS).then_some((avg, active))
    }

    /// Keep only these PIDs.
    pub fn retain(&mut self, keep: &std::collections::HashSet<u32>) {
        self.pids.retain(|p, _| keep.contains(p));
    }
}

// ── The gate ───────────────────────────────────────────────────────

/// Call, meeting and streaming programs that capture and send by design.
const CALL_APPS: &[&str] = &[
    "discord.exe", "teams.exe", "ms-teams.exe", "zoom.exe", "skype.exe", "slack.exe", "whatsapp.exe",
    "signal.exe", "telegram.exe", "webex.exe", "ciscocollabhost.exe", "obs64.exe", "obs32.exe",
    "streamlabs obs.exe", "nvidia broadcast.exe", "xsplit.core.exe", "chrome.exe", "msedge.exe",
    "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe", "helium.exe", "steam.exe",
    "steamwebhelper.exe", "parsecd.exe", "moonlight.exe", "sunshine.exe", "anydesk.exe", "teamviewer.exe",
];

pub fn call_app(exe: &str) -> bool { CALL_APPS.contains(&exe.trim().to_ascii_lowercase().as_str()) }

/// Everything the gate needs about one program using a capability.
#[derive(Debug, Clone, Default)]
pub struct CaptureCase {
    pub exe:            String,
    /// None = signature not known.
    pub signed:         Option<bool>,
    pub fresh_download: bool,
    /// It shows at least one visible, titled window.
    pub visible_window: bool,
    /// Seconds since you last gave it input (None = not this session).
    pub input_ago:      Option<f64>,
    /// (average bytes/s, active seconds) it is sending.
    pub upload:         Option<(u64, usize)>,
    /// It runs from where programs are installed (not a folder any program
    /// can write to).
    pub installed:      bool,
}

pub const RECENT_INPUT_SECS: f64 = 300.0;

/// Why it looks like secret listening (None = it doesn't).
pub fn judge(c: &CaptureCase) -> Option<(u8, Vec<String>)> {
    let (bps, _) = c.upload?;
    if c.visible_window { return None; }
    if c.input_ago.map_or(false, |a| a < RECENT_INPUT_SECS) { return None; }
    // A signed call app does this in a minimized call — but a signature
    // proves who built it, not who is driving it (a hijacked or injected
    // browser can stream the microphone too). It is recorded, quietly.
    let trusted_call = call_app(&c.exe) && c.signed == Some(true) && !c.fresh_download && c.installed;
    let mut why = vec![
        format!("sending about {}/s", crate::utils::net::format_bytes(bps as f64)),
        "with no window on screen".to_string(),
        "and you haven't used it in the last 5 minutes".to_string(),
    ];
    let mut severity = 80;
    if trusted_call {
        why.push("a call app (it does this in a minimized call) \u{2014} recorded, not alerted: check it if you aren't in a call".into());
        return Some((40, why));
    }
    match c.signed {
        Some(false) => { severity = 90; why.push("unsigned".into()); }
        None => why.push("its signature isn't known yet".into()),
        Some(true) => {}
    }
    if c.fresh_download { severity = 90; why.push("downloaded in the last week".into()); }
    Some((severity, why))
}

// ── The worker (Windows) ───────────────────────────────────────────

/// Watches the consent store; `drain()` yields the newest in-use set.
pub struct CaptureWatch {
    rx: Option<Receiver<Vec<InUse>>>,
    pub error: Option<String>,
}

impl CaptureWatch {
    pub fn spawn() -> Self {
        #[cfg(windows)]
        {
            let (tx, rx) = mpsc::channel();
            let (ready_tx, ready_rx) = mpsc::channel();
            let ok = std::thread::Builder::new().name("capture-watch".into())
                .spawn(move || worker::run(tx, ready_tx)).is_ok();
            if !ok { return Self { rx: None, error: Some("couldn't start the camera/microphone watch".into()) }; }
            return match ready_rx.recv_timeout(std::time::Duration::from_secs(3)) {
                Ok(Ok(())) => Self { rx: Some(rx), error: None },
                Ok(Err(e)) => Self { rx: None, error: Some(e) },
                Err(_) => Self { rx: None, error: Some("the camera/microphone watch didn't start".into()) },
            };
        }
        #[cfg(not(windows))]
        { let _ = mpsc::channel::<Vec<InUse>>(); Self { rx: None, error: Some("needs Windows".into()) } }
    }

    pub fn is_running(&self) -> bool { self.rx.is_some() }

    /// The newest snapshot since the last call (None = nothing changed).
    pub fn drain(&self) -> Option<Vec<InUse>> {
        self.rx.as_ref()?.try_iter().last()
    }
}

#[cfg(windows)]
mod worker {
    use super::*;
    use std::sync::mpsc::Sender;

    type Handle = isize;
    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_NOTIFY: u32 = 0x0010;
    const REG_NOTIFY_CHANGE_NAME: u32 = 0x1;
    const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x4;
    const RRF_RT_QWORD: u32 = 0x48;
    /// Re-read the store this often whatever the notification does.
    const POLL_MS: u32 = 2_000;
    const WAIT_TIMEOUT: u32 = 0x102;
    const TH32CS_SNAPPROCESS: u32 = 0x2;
    const STORE: &str = r"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(hkey: isize, sub: *const u16, opts: u32, sam: u32, out: *mut isize) -> i32;
        fn RegEnumKeyExW(hkey: isize, i: u32, name: *mut u16, len: *mut u32, r: *mut u32, class: *mut u16, cl: *mut u32, ft: *mut u64) -> i32;
        fn RegGetValueW(hkey: isize, sub: *const u16, value: *const u16, flags: u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32;
        fn RegNotifyChangeKeyValue(hkey: isize, subtree: i32, filter: u32, event: Handle, asynchronous: i32) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }
    /// PROCESSENTRY32W — 568 bytes, szExeFile @44 (C probe, SDK 10.0.26100).
    #[repr(C)]
    pub(super) struct ProcessEntry32W {
        pub size: u32, pub usage: u32, pub pid: u32, pub heap_id: usize, pub module_id: u32,
        pub threads: u32, pub parent_pid: u32, pub pri_class_base: i32, pub flags: u32,
        pub exe_file: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateEventW(attrs: *const u8, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
        fn WaitForMultipleObjects(n: u32, handles: *const Handle, wait_all: i32, ms: u32) -> u32;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snap: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snap: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(h: Handle) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    fn open(root: isize, path: &str, sam: u32) -> Option<isize> {
        let mut k = 0isize;
        (unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, sam, &mut k) } == 0).then_some(k)
    }

    fn subkeys(k: isize) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..4096u32 {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe { RegEnumKeyExW(k, i, buf.as_mut_ptr(), &mut len, std::ptr::null_mut(),
                                           std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            if r != 0 { break; }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    fn qword(k: isize, sub: &str, value: &str) -> u64 {
        let mut v = 0u64;
        let mut cb = 8u32;
        let r = unsafe { RegGetValueW(k, wide(sub).as_ptr(), wide(value).as_ptr(), RRF_RT_QWORD,
                                      std::ptr::null_mut(), &mut v as *mut u64 as *mut u8, &mut cb) };
        if r == 0 { v } else { 0 }
    }

    /// Lower-case exe names of running processes.
    fn running() -> std::collections::HashSet<String> {
        let mut out = std::collections::HashSet::new();
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == -1 || snap == 0 { return out; }
            let mut e: ProcessEntry32W = std::mem::zeroed();
            e.size = std::mem::size_of::<ProcessEntry32W>() as u32;
            let mut ok = Process32FirstW(snap, &mut e);
            while ok != 0 {
                let n = e.exe_file.iter().position(|&u| u == 0).unwrap_or(260);
                out.insert(String::from_utf16_lossy(&e.exe_file[..n]).to_ascii_lowercase());
                ok = Process32NextW(snap, &mut e);
            }
            CloseHandle(snap);
        }
        out
    }

    /// Everything in use under one root's consent store. `alive` (the running
    /// programs) is taken only when a desktop program reads as in use — the
    /// process snapshot is the one costly part, and idle reads never need it.
    pub(super) fn read(root: isize, alive: &mut Option<std::collections::HashSet<String>>) -> Vec<InUse> {
        let mut out = Vec::new();
        for (cap, name) in [(Capability::Microphone, "microphone"), (Capability::Camera, "webcam")] {
            let Some(k) = open(root, &format!(r"{}\{}", STORE, name), KEY_READ) else { continue };
            // Store apps: direct subkeys other than NonPackaged.
            for pkg in subkeys(k).into_iter().filter(|s| s != "NonPackaged") {
                let (a, b) = (qword(k, &pkg, "LastUsedTimeStart"), qword(k, &pkg, "LastUsedTimeStop"));
                if in_use(a, b) {
                    out.push(InUse { cap, app: pkg.clone(), packaged: true, since: filetime_to_unix(a).unwrap_or(0.0) });
                }
            }
            if let Some(np) = open(k, "NonPackaged", KEY_READ) {
                for key in subkeys(np) {
                    let (a, b) = (qword(np, &key, "LastUsedTimeStart"), qword(np, &key, "LastUsedTimeStop"));
                    if !in_use(a, b) { continue; }
                    let path = unmangle(&key);
                    // A program that crashed never wrote its Stop time: only
                    // what is still running counts.
                    let exe = crate::core::identity::exe_name(&path);
                    if !alive.get_or_insert_with(running).contains(&exe) { continue; }
                    out.push(InUse { cap, app: path, packaged: false, since: filetime_to_unix(a).unwrap_or(0.0) });
                }
                unsafe { RegCloseKey(np) };
            }
            unsafe { RegCloseKey(k) };
        }
        out
    }

    pub(super) fn run(tx: Sender<Vec<InUse>>, ready: Sender<Result<(), String>>) {
        let roots: Vec<(isize, isize, Handle)> = [HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE].into_iter()
            .filter_map(|root| {
                let k = open(root, STORE, KEY_READ | KEY_NOTIFY)?;
                let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                (ev != 0).then_some((root, k, ev))
            })
            .collect();
        if roots.is_empty() { let _ = ready.send(Err("the camera/microphone usage records couldn't be opened".into())); return; }
        let _ = ready.send(Ok(()));
        let arm = |k: isize, ev: Handle| unsafe {
            RegNotifyChangeKeyValue(k, 1, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, ev, 1)
        };
        for &(_, k, ev) in &roots { arm(k, ev); }
        let handles: Vec<Handle> = roots.iter().map(|r| r.2).collect();
        let mut last: Vec<InUse> = Vec::new();
        let mut first = true;
        loop {
            let mut alive = None;
            let mut now: Vec<InUse> = Vec::new();
            for &(root, _, _) in &roots { now.extend(read(root, &mut alive)); }
            if first || now != last {
                first = false;
                if tx.send(now.clone()).is_err() { return; }
                crate::utils::wake::wake();
                last = now;
            }
            // The change notification is not enough: on this Windows 11 the
            // consent-store writes (camera on: Start, Stop = 0) never signal it
            // (seen live 2026-10-29: the store read "in use" for 6 s, the event
            // stayed unset). So re-read every 2 s as well — a few dozen registry
            // values, and the process list only while something is in use.
            let timeout = POLL_MS;
            let w = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout) };
            if w != WAIT_TIMEOUT {
                if let Some(&(_, k, ev)) = roots.get(w as usize) { arm(k, ev); }
            }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_filetimes_and_the_in_use_rule() {
        assert_eq!(unmangle(r"C:#Program Files#obs-studio#bin#64bit#obs64.exe"), r"C:\Program Files\obs-studio\bin\64bit\obs64.exe");
        // 1970-01-01 is FILETIME 116 444 736 000 000 000 (100-ns ticks since 1601).
        assert_eq!(filetime_to_unix(116_444_736_000_000_000), Some(0.0));
        assert_eq!(filetime_to_unix(116_444_736_010_000_000), Some(1.0));
        assert_eq!(filetime_to_unix(0), None);
        assert!(in_use(100, 0), "started, never stopped");
        assert!(in_use(200, 100), "started again after the last stop");
        assert!(!in_use(100, 200), "stopped");
        assert!(!in_use(0, 0), "never used");
        let i = InUse { cap: Capability::Camera, app: r"C:\x\Discord.exe".into(), packaged: false, since: 0.0 };
        assert_eq!(i.display(), "Discord.exe");
        let p = InUse { cap: Capability::Microphone, app: "Microsoft.WindowsCamera_8wekyb3d8bbwe".into(), packaged: true, since: 0.0 };
        assert_eq!(p.display(), "Microsoft.WindowsCamera");
    }

    #[test]
    fn the_meter_needs_a_sustained_upload() {
        let mut m = UploadMeter::new();
        for s in 0..10 { m.observe(7, 30 * 1024, 1000.0 + s as f64); }
        assert!(m.upload(7, 1009.5).is_some());
        let mut m = UploadMeter::new();
        m.observe(7, 2 * 1024 * 1024, 1000.0); // one burst
        assert!(m.upload(7, 1009.5).is_none(), "a single burst isn't a stream");
        let mut m = UploadMeter::new();
        for s in 0..10 { m.observe(7, 6 * 1024, 1000.0 + s as f64); } // a voice call
        assert!(m.upload(7, 1009.5).is_none(), "voice-rate sending stays under the threshold");
        for p in 0..200 { m.observe(p, 1, 1.0); }
        assert!(m.pids.len() <= MAX_METERED);
    }

    fn case() -> CaptureCase {
        CaptureCase { exe: "svc_audio.exe".into(), signed: Some(false), fresh_download: false,
                      visible_window: false, input_ago: None, upload: Some((60 * 1024, 10)), installed: true }
    }

    #[test]
    fn hidden_untouched_uploading_capture_is_listening() {
        let (sev, why) = judge(&case()).expect("fires");
        assert_eq!(sev, 90);
        assert!(why.iter().any(|w| w == "with no window on screen"));
    }

    #[test]
    fn calls_windows_input_and_quiet_programs_do_not_fire() {
        let mut c = case();
        c.upload = None;
        assert!(judge(&c).is_none(), "not sending");
        let mut c = case();
        c.visible_window = true;
        assert!(judge(&c).is_none(), "it shows a window");
        let mut c = case();
        c.input_ago = Some(60.0);
        assert!(judge(&c).is_none(), "you used it a minute ago");
        let mut c = case();
        c.exe = "Discord.exe".into();
        c.signed = Some(true);
        // A signed call app minimized to the tray: recorded quietly (severity
        // 40, no toast), never skipped — a signature isn't who is driving it.
        assert_eq!(judge(&c).map(|(s, _)| s), Some(40), "a signed call app, window closed to the tray");
        // The same name from a folder any program can write to gets no softening.
        c.installed = false;
        assert!(judge(&c).map_or(false, |(s, _)| s >= 80));
        c.installed = true;
        // …but an unsigned or freshly downloaded "Discord.exe" gets no pass.
        c.signed = Some(false);
        assert!(judge(&c).is_some());
        c.signed = Some(true);
        c.fresh_download = true;
        assert!(judge(&c).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn process_entry_layout_matches_the_sdk_probe() {
        assert_eq!(std::mem::size_of::<worker::ProcessEntry32W>(), 568);
        let e: worker::ProcessEntry32W = unsafe { std::mem::zeroed() };
        let base = &e as *const _ as usize;
        assert_eq!(e.exe_file.as_ptr() as usize - base, 44);
        assert_eq!(&e.heap_id as *const _ as usize - base, 16);
        assert_eq!(&e.parent_pid as *const _ as usize - base, 32);
    }

    #[cfg(windows)]
    #[test]
    fn the_watch_starts_and_reads() {
        let w = CaptureWatch::spawn();
        assert!(w.is_running(), "{:?}", w.error);
        // The first snapshot always arrives (possibly empty).
        let mut got = None;
        for _ in 0..50 {
            if let Some(s) = w.drain() { got = Some(s); break; }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(got.is_some(), "no first snapshot");
    }

    /// Live diagnostic: print every snapshot for `TS_CAPTURE_SECS` (default
    /// 20) — start something that uses the camera or microphone meanwhile.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_capture_watch_prints() {
        let secs: u64 = std::env::var("TS_CAPTURE_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(20);
        let w = CaptureWatch::spawn();
        println!("running: {} {:?}", w.is_running(), w.error);
        let start = std::time::Instant::now();
        while start.elapsed().as_secs() < secs {
            if let Some(s) = w.drain() {
                println!("{:>5.1} s: {:?}", start.elapsed().as_secs_f64(), s.iter().map(|u| (u.cap, u.app.as_str())).collect::<Vec<_>>());
            }
            // The same read without waiting for a change notification.
            let direct = worker::read(0x8000_0001u32 as i32 as isize, &mut None);
            if !direct.is_empty() {
                println!("{:>5.1} s direct: {:?}", start.elapsed().as_secs_f64(), direct.iter().map(|u| (u.cap, u.app.as_str())).collect::<Vec<_>>());
            }
            std::thread::sleep(std::time::Duration::from_millis(1000));
        }
    }
}
