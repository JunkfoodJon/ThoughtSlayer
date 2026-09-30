// Suppress the Windows console window — ThoughtSlayer is a GUI-only application.
#![cfg_attr(target_os = "windows", windows_subsystem = "windows")]

// All logic lives in the library crate so it is unit-testable without the
// admin manifest this binary embeds (see build.rs / lib.rs).
use thoughtslayer::app;

use eframe::egui;

/// Window state saved to disk for persistence across sessions.
#[derive(serde::Serialize, serde::Deserialize)]
struct WindowState {
    x: f32,
    y: f32,
    width: f32,
    height: f32,
    maximized: bool,
}

/// Locate the data directory using the same ancestor-walk logic that app.rs uses.
/// In production the data/ folder is next to the exe; in dev builds (target/debug/)
/// this walks up the tree until it finds the real data/ folder.
fn find_data_dir() -> std::path::PathBuf {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    exe_dir.ancestors()
        .take(6)
        .map(|a| a.join("data"))
        .find(|d| d.join("blocklists").is_dir() || d.join("friends.json").is_file())
        .unwrap_or_else(|| exe_dir.join("data"))
}

fn state_path() -> std::path::PathBuf {
    find_data_dir().join("window_state.json")
}

fn load_window_state() -> Option<WindowState> {
    let path = state_path();
    let data = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&data).ok()
}

/// Get primary monitor resolution on Windows for centering.
#[cfg(windows)]
fn screen_size() -> (f32, f32) {
    extern "system" {
        fn GetSystemMetrics(nIndex: i32) -> i32;
    }
    unsafe {
        (GetSystemMetrics(0) as f32, GetSystemMetrics(1) as f32)
    }
}

#[cfg(not(windows))]
fn screen_size() -> (f32, f32) {
    (1920.0, 1080.0)
}

/// Bounding box of all monitors (x, y, w, h) in screen coordinates.
#[cfg(windows)]
fn virtual_screen() -> (f32, f32, f32, f32) {
    extern "system" {
        fn GetSystemMetrics(nIndex: i32) -> i32;
    }
    // SM_XVIRTUALSCREEN=76, SM_YVIRTUALSCREEN=77, SM_CXVIRTUALSCREEN=78, SM_CYVIRTUALSCREEN=79
    unsafe {
        (GetSystemMetrics(76) as f32, GetSystemMetrics(77) as f32,
         GetSystemMetrics(78) as f32, GetSystemMetrics(79) as f32)
    }
}

#[cfg(not(windows))]
fn virtual_screen() -> (f32, f32, f32, f32) {
    (0.0, 0.0, 1920.0, 1080.0)
}

/// Load the embedded icon PNG, resize to 256×256, and return egui IconData for taskbar display.
/// 256×256 is the largest size Windows uses for taskbar/alt-tab icons.
fn load_embedded_icon() -> Option<egui::IconData> {
    let png_bytes = include_bytes!("../assets/icon.png");
    let img = image::load_from_memory(png_bytes).ok()?
        .resize(256, 256, image::imageops::FilterType::Lanczos3)
        .into_rgba8();
    Some(egui::IconData { rgba: img.into_raw(), width: 256, height: 256 })
}

/// Install a panic hook that appends crash details to data/crash.log (with a
/// timestamp) before running the default handler.  Session/window state is
/// already autosaved every ~30 s, so a crash loses at most that much; this hook
/// makes the crash itself diagnosable after the fact.
fn install_crash_logger() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let location = info.location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "unknown".to_string());
        let msg = info.payload().downcast_ref::<&str>().map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "<non-string panic payload>".to_string());
        let entry = format!("[{}] PANIC at {} — {}\n", ts, location, msg);

        use std::io::Write;
        let path = find_data_dir().join("crash.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = f.write_all(entry.as_bytes());
        }
        default_hook(info);
    }));
}

fn main() -> eframe::Result {
    env_logger::init();
    install_crash_logger();

    let default_w = 1400.0_f32;
    let default_h = 820.0_f32;

    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([default_w, default_h])
        .with_min_inner_size([1100.0, 650.0])
        .with_title("ThoughtSlayer \u{2014} Network Sentinel")
        .with_decorations(false)
        .with_transparent(true);

    // Restore saved window position/size, or center on screen. A saved
    // position must leave the title bar reachable on the current (virtual,
    // multi-monitor) desktop — otherwise (monitor unplugged, or a position
    // captured while minimized) fall back to centering.
    let saved = load_window_state().filter(|s| {
        let (vx, vy, vw, vh) = virtual_screen();
        s.width >= 200.0 && s.height >= 150.0
            && s.x + s.width - 120.0 >= vx && s.x + 120.0 <= vx + vw
            && s.y >= vy - 10.0 && s.y + 40.0 <= vy + vh
    });
    if let Some(state) = saved {
        viewport = viewport
            .with_position([state.x, state.y])
            // Min 1100×650, but never larger than the desktop itself.
            .with_inner_size([
                state.width.max(1100.0).min(virtual_screen().2.max(1100.0)),
                state.height.max(650.0).min(virtual_screen().3.max(650.0)),
            ]);
        if state.maximized {
            viewport = viewport.with_maximized(true);
        }
    } else {
        // Center on primary monitor
        let (sw, sh) = screen_size();
        let cx = ((sw - default_w) / 2.0).max(0.0);
        let cy = ((sh - default_h) / 2.0).max(0.0);
        viewport = viewport.with_position([cx, cy]);
    }

    // Taskbar icon — loaded from embedded PNG
    if let Some(icon) = load_embedded_icon() {
        viewport = viewport.with_icon(std::sync::Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "ThoughtSlayer",
        options,
        Box::new(|cc| Ok(Box::new(app::ThoughtSlayerApp::new(cc)))),
    )
}
