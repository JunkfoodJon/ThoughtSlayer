//! Wake the UI when a background worker has news.
//!
//! The UI draws nothing while nothing changes. A frame comes from input, from
//! the one-second heartbeat, from an animation that is actually moving — or
//! from here, when a worker (the connection poller, the clipboard watcher, …)
//! has just queued something worth showing. Before this, a fixed 12 fps
//! title-bar timer doubled as the data pump and kept the whole app drawing
//! all the time (PHILOSOPHY tenet 7, "Idle means zero work").

use std::sync::OnceLock;

use eframe::egui;

static CTX: OnceLock<egui::Context> = OnceLock::new();

/// Called once, at start-up.
pub fn install(ctx: &egui::Context) {
    let _ = CTX.set(ctx.clone());
}

/// Ask for a frame soon. Cheap, callable from any thread; does nothing before
/// `install` (unit tests, workers started before the window exists).
pub fn wake() {
    if let Some(c) = CTX.get() {
        c.request_repaint();
    }
}
