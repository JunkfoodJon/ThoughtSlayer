//! Opt-in frame profiler. With `TS_PERF=1` in the environment, every 10 s it
//! writes the frame rate and how long `update` took to stderr:
//!
//! `[perf] 10.0 s: 11 frames (1.1/s), update avg 4.2 ms, max 9.8 ms`
//!
//! Off (the default) it costs one cached check per frame. "Profile before
//! you optimize" (PHILOSOPHY tenet 8) — this is how the idle cost is measured.

use std::cell::RefCell;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var("TS_PERF").map_or(false, |v| v == "1"))
}

struct Stats {
    since: Instant, frames: u32, total: Duration, max: Duration,
    /// Who asked for the frames: "file:line" → count (egui's repaint causes).
    causes: std::collections::HashMap<String, u32>,
}

/// Note what requested the previous frame (call once per frame, with the
/// egui context). Reported with the frame stats, busiest first.
pub fn note_causes(ctx: &eframe::egui::Context) {
    if !enabled() { return; }
    let causes = ctx.repaint_causes();
    STATS.with(|s| {
        if let Some(st) = s.borrow_mut().as_mut() {
            for c in causes {
                *st.causes.entry(format!("{}:{}", c.file.rsplit(['/', '\\']).next().unwrap_or(c.file), c.line)).or_default() += 1;
            }
        }
    });
}

thread_local! {
    static STATS: RefCell<Option<Stats>> = const { RefCell::new(None) };
}

/// Times one section; with `TS_PERF=1`, anything slower than 8 ms is logged
/// by name (`[perf] slow: save_session 142.0 ms`) — how hitches are found.
pub struct Span(Option<(Instant, &'static str)>);

pub fn span(name: &'static str) -> Span {
    Span(enabled().then(|| (Instant::now(), name)))
}

impl Drop for Span {
    fn drop(&mut self) {
        if let Some((t0, name)) = self.0 {
            let ms = t0.elapsed().as_secs_f64() * 1000.0;
            if ms >= 8.0 { eprintln!("[perf] slow: {} {:.1} ms", name, ms); }
        }
    }
}

/// Times one frame: create at the top of `update`, and it records itself
/// when dropped (early returns included).
pub struct FrameTimer(Option<Instant>);

pub fn frame() -> FrameTimer {
    FrameTimer(enabled().then(Instant::now))
}

impl Drop for FrameTimer {
    fn drop(&mut self) {
        let Some(t0) = self.0 else { return };
        let took = t0.elapsed();
        STATS.with(|s| {
            let mut s = s.borrow_mut();
            let st = s.get_or_insert_with(|| Stats { since: t0, frames: 0, total: Duration::ZERO, max: Duration::ZERO,
                causes: Default::default() });
            st.frames += 1;
            st.total += took;
            st.max = st.max.max(took);
            let span = st.since.elapsed();
            if span >= Duration::from_secs(10) {
                let secs = span.as_secs_f64();
                eprintln!("[perf] {:.1} s: {} frames ({:.1}/s), update avg {:.1} ms, max {:.1} ms",
                    secs, st.frames, st.frames as f64 / secs,
                    st.total.as_secs_f64() * 1000.0 / st.frames.max(1) as f64, st.max.as_secs_f64() * 1000.0);
                let mut causes: Vec<(&String, &u32)> = st.causes.iter().collect();
                causes.sort_by(|a, b| b.1.cmp(a.1));
                for (at, n) in causes.into_iter().take(6) { eprintln!("[perf]    {n:>5} \u{00D7} {at}"); }
                *s = None;
            }
        });
    }
}

/// ThoughtSlayer's own cost for the status bar ("0.4% CPU · 58 MB"): CPU
/// time since the last sample as a share of every core, and the working set.
/// Sampled on the heartbeat, never per frame (tenet 7: lighter than what it
/// watches — and it says so out loud).
pub struct SelfUsage {
    last:        Option<(Instant, u64)>,
    pub cpu_pct: f32,
    pub bytes:   u64,
}

impl SelfUsage {
    pub fn new() -> Self { Self { last: None, cpu_pct: 0.0, bytes: 0 } }

    /// Take a sample when `every` has passed since the last one.
    pub fn sample(&mut self, every: Duration) {
        let now = Instant::now();
        if self.last.map_or(false, |(t, _)| now.duration_since(t) < every) { return; }
        let Some((cpu, bytes)) = own_cpu_and_memory() else { return };
        if let Some((t, c)) = self.last {
            let wall = now.duration_since(t).as_secs_f64();
            let cores = std::thread::available_parallelism().map_or(1, |n| n.get()) as f64;
            // CPU times are in 100-ns ticks.
            let used = cpu.saturating_sub(c) as f64 / 1e7;
            if wall > 0.0 { self.cpu_pct = (used / wall / cores * 100.0) as f32; }
        }
        self.bytes = bytes;
        self.last = Some((now, cpu));
    }
}

/// (kernel + user CPU in 100-ns ticks, working set in bytes) of this process.
#[cfg(windows)]
fn own_cpu_and_memory() -> Option<(u64, u64)> {
    /// PROCESS_MEMORY_COUNTERS (psapi.h): cb, PageFaultCount, then SIZE_Ts.
    #[repr(C)]
    #[allow(dead_code)] // laid out for Windows; only the working set is read
    struct Counters { cb: u32, faults: u32, peak_ws: usize, ws: usize, qpp: usize, qp: usize,
                      qpnp: usize, qnp: usize, pagefile: usize, peak_pagefile: usize }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetProcessTimes(handle: isize, creation: *mut u64, exit: *mut u64, kernel: *mut u64, user: *mut u64) -> i32;
        fn K32GetProcessMemoryInfo(handle: isize, counters: *mut Counters, cb: u32) -> i32;
    }
    unsafe {
        let h = GetCurrentProcess();
        let (mut c, mut e, mut k, mut u) = (0u64, 0u64, 0u64, 0u64);
        if GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) == 0 { return None; }
        let mut m: Counters = std::mem::zeroed();
        m.cb = std::mem::size_of::<Counters>() as u32;
        let bytes = if K32GetProcessMemoryInfo(h, &mut m, m.cb) != 0 { m.ws as u64 } else { 0 };
        Some((k + u, bytes))
    }
}

#[cfg(not(windows))]
fn own_cpu_and_memory() -> Option<(u64, u64)> { None }
