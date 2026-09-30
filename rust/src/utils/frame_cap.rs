//! Never draw faster than the display can show.
//!
//! egui redraws on every input event, and a gaming mouse reports up to 1000
//! times a second; vsync didn't throttle it here (595 frames/s were measured
//! while the pointer moved over the window). Every frame past the display's
//! refresh rate is invisible work. `FrameCap::wait` spaces frames at least one
//! refresh apart (the rate read from Windows — 60, 144, … Hz), so input costs
//! at most what the screen can show, and idle costs nothing (no frames, no
//! waiting).

use std::time::{Duration, Instant};

/// The ceiling, whatever the display: at 144 Hz pointer motion, dragging and
/// scrolling are already fully smooth, and the app's own animations run at
/// 25–30 fps. A 360 Hz panel (measured here: 327 fps under a 1 kHz mouse)
/// would otherwise cost 2.5× the work for nothing visible to a dashboard.
pub const MAX_HZ: u32 = 144;

pub struct FrameCap {
    min:  Duration,
    last: Option<Instant>,
}

impl FrameCap {
    pub fn new() -> Self { Self::with_hz(display_hz().min(MAX_HZ)) }

    pub fn with_hz(hz: u32) -> Self {
        Self { min: Duration::from_secs_f64(1.0 / hz.clamp(30, 360) as f64), last: None }
    }

    /// Call at the top of each frame: sleeps only if the last frame was less
    /// than one refresh ago.
    pub fn wait(&mut self) {
        if let Some(t) = self.last {
            let since = t.elapsed();
            if since < self.min { std::thread::sleep(self.min - since); }
        }
        self.last = Some(Instant::now());
    }
}

impl Default for FrameCap { fn default() -> Self { Self::new() } }

/// The display's refresh rate (Hz); 60 when Windows can't say.
pub fn display_hz() -> u32 {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" {
            fn GetDC(hwnd: isize) -> isize;
            fn ReleaseDC(hwnd: isize, dc: isize) -> i32;
        }
        #[link(name = "gdi32")]
        extern "system" { fn GetDeviceCaps(dc: isize, index: i32) -> i32; }
        const VREFRESH: i32 = 116;
        unsafe {
            let dc = GetDC(0);
            if dc != 0 {
                let hz = GetDeviceCaps(dc, VREFRESH);
                ReleaseDC(0, dc);
                // 0 / 1 mean "the hardware default" — not a number to trust.
                if (30..=360).contains(&hz) { return hz as u32; }
            }
        }
    }
    60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_spaced_one_refresh_apart() {
        let mut c = FrameCap::with_hz(100); // 10 ms
        let t0 = Instant::now();
        for _ in 0..6 { c.wait(); }
        // Five gaps after the first frame: at least ~50 ms.
        assert!(t0.elapsed() >= Duration::from_millis(48), "{:?}", t0.elapsed());
        // An idle gap longer than one refresh costs no wait.
        std::thread::sleep(Duration::from_millis(20));
        let t1 = Instant::now();
        c.wait();
        assert!(t1.elapsed() < Duration::from_millis(5));
        assert!((30..=360).contains(&display_hz()));
    }
}
