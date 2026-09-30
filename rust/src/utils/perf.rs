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
