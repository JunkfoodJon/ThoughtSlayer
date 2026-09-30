//! Unelevated visual preview harness.
//!
//! The real binary embeds a `requireAdministrator` manifest (build.rs applies it
//! to bin targets only), which makes it impossible to launch for a quick visual
//! check without a UAC prompt. This example links the same library `App` with
//! no manifest so the UI can be opened, resized and screenshotted unelevated.
//! Admin-only features (firewall writes, connection kill, ETW kernel session)
//! degrade exactly as they do in any unelevated run.
//!
//!   cargo build --release --example visual_preview
//!
//! Pick the starting screen with TS_PREVIEW_VIEW (e.g. `monitor:log`, `map`,
//! or `map:menu` to open the busiest marker's right-click menu).
//! The preview runs its own ETW session ("ThoughtSlayerETW-Preview"), so it
//! can run beside the live app without touching its telemetry.
//! Tip: copy the exe next to a *copy* of `data/` so the preview does not
//! overwrite the live session/window state files.

use eframe::egui;

// Live heap bytes (harness only): with TS_PERF=1 it's logged every 10 s, so a
// memory change can be told apart — our own data vs a driver or a system DLL.
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};
struct Counting;
static LIVE: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() { LIVE.fetch_add(l.size(), Ordering::Relaxed); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        LIVE.fetch_sub(l.size(), Ordering::Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            LIVE.fetch_add(new, Ordering::Relaxed);
            LIVE.fetch_sub(l.size(), Ordering::Relaxed);
        }
        q
    }
}
#[global_allocator]
static ALLOC: Counting = Counting;

fn main() -> eframe::Result {
    env_logger::init();
    if std::env::var("TS_PERF").map_or(false, |v| v == "1") {
        std::thread::spawn(|| loop {
            std::thread::sleep(std::time::Duration::from_secs(10));
            eprintln!("[perf] heap live {:.1} MB", LIVE.load(Ordering::Relaxed) as f64 / 1_048_576.0);
        });
    }
    // Own ETW session: sharing the live app's "ThoughtSlayerETW" would stop
    // its telemetry when the preview starts (or when a harness cleans up).
    thoughtslayer::core::etw::use_session_name("ThoughtSlayerETW-Preview");
    let w: f32 = std::env::var("TS_PREVIEW_W").ok().and_then(|v| v.parse().ok()).unwrap_or(1400.0);
    let h: f32 = std::env::var("TS_PREVIEW_H").ok().and_then(|v| v.parse().ok()).unwrap_or(820.0);
    // Window position (e.g. TS_PREVIEW_X=1960 to open on a second monitor
    // to the right of a 1920-wide primary).
    let x: f32 = std::env::var("TS_PREVIEW_X").ok().and_then(|v| v.parse().ok()).unwrap_or(40.0);
    let y: f32 = std::env::var("TS_PREVIEW_Y").ok().and_then(|v| v.parse().ok()).unwrap_or(40.0);
    let viewport = egui::ViewportBuilder::default()
        .with_inner_size([w, h])
        .with_min_inner_size([1100.0, 650.0])
        .with_position([x, y])
        .with_title("ThoughtSlayer \u{2014} Visual Preview")
        .with_decorations(false)
        .with_transparent(true);
    eframe::run_native(
        "ThoughtSlayer",
        eframe::NativeOptions { viewport, ..Default::default() },
        Box::new(|cc| {
            let mut app = thoughtslayer::app::ThoughtSlayerApp::new(cc);
            // e.g. TS_PREVIEW_VIEW=monitor:log  |  dashboard  |  map
            if let Ok(spec) = std::env::var("TS_PREVIEW_VIEW") {
                app.preview_select(&spec);
            }
            Ok(Box::new(app))
        }),
    )
}
