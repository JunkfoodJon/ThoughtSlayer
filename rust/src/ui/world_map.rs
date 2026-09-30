//! World-map texture – rendered from Natural Earth 10m vector data.
//!
//! The map image is a dark equirectangular projection PNG (7680x3840)
//! embedded at compile time. It is drawn as a full-coverage background behind
//! the geo overlay.
//!
//! Two problems with the original "decode on first view, draw the 7680px
//! texture at any size" approach, both fixed here:
//! * **UI hitch** — decoding the PNG (and building a 118 MB RGBA buffer) ran on
//!   the UI thread the first time the MAP tab opened. It now runs on a worker
//!   thread; the vector coastlines draw alone until the texture lands.
//! * **Aliasing / shimmer** — egui 0.28 has no mipmaps, so minifying a 7680px
//!   texture into a ~1500px map with LINEAR filtering samples every ~5th texel.
//!   The worker builds a small area-averaged pyramid (1920 / 3840 / 7680) and
//!   `render` picks the smallest level that still covers the on-screen width.
//!
//! Memory (PHILOSOPHY tenet 7, "put a limit on everything"): the full 7680
//! level alone is 118 MB and matters only when zoomed well in. So only the
//! 1920 + 3840 levels (37 MB) load with the map; the full level is decoded
//! when a frame actually needs it (the 3840 level stands in meanwhile) and
//! dropped 30 s after it stops being needed; and everything is released once
//! the map hasn't been on screen for 5 minutes (it reloads on the next view).

use std::sync::mpsc;

use eframe::egui;

static MAP_PNG: &[u8] = include_bytes!("../../assets/world_map.png");

/// Drop the full-resolution level this long after the last frame needed it.
const FULL_KEEP_SECS: f64 = 30.0;
/// Release every level after the map has been off screen this long.
const IDLE_RELEASE_SECS: f64 = 300.0;

/// Lazily-loaded world map texture pyramid.
pub struct WorldMap {
    /// Levels ordered small → large (by width): 1920, 3840.
    levels:  Vec<egui::TextureHandle>,
    rx:      Option<mpsc::Receiver<Vec<egui::TextureHandle>>>,
    started: bool,
    /// The 7680 level, only while zoom needs it.
    full:    Option<egui::TextureHandle>,
    full_rx: Option<mpsc::Receiver<egui::TextureHandle>>,
    /// egui time a frame last needed the full level / last drew the map.
    full_wanted_at: f64,
    shown_at:       f64,
}

fn decode() -> Option<image::RgbaImage> {
    match image::load_from_memory(MAP_PNG) {
        Ok(i) => Some(i.to_rgba8()),
        Err(e) => { log::warn!("world map decode failed: {e}"); None }
    }
}

impl WorldMap {
    pub fn new() -> Self {
        Self { levels: Vec::new(), rx: None, started: false, full: None, full_rx: None,
               full_wanted_at: 0.0, shown_at: 0.0 }
    }

    /// Kick off the background decode on first call; collect the result when
    /// it is ready. Cheap no-op once loaded.
    pub fn ensure_loaded(&mut self, ctx: &egui::Context) {
        self.shown_at = ctx.input(|i| i.time);
        if !self.started {
            self.started = true;
            let (tx, rx) = mpsc::channel();
            let ctx2 = ctx.clone();
            let spawned = std::thread::Builder::new()
                .name("world_map_decode".into())
                .spawn(move || {
                    let Some(img) = decode() else { return };
                    let (w, h) = img.dimensions();
                    let mut levels = Vec::new();
                    // Area-averaged downsamples (`thumbnail` box-filters), smallest first.
                    for div in [4u32, 2] {
                        if w / div >= 256 {
                            let small = image::imageops::thumbnail(&img, w / div, h / div);
                            levels.push(upload(&ctx2, &format!("world_map_{}", w / div), &small));
                        }
                    }
                    let _ = tx.send(levels);
                    ctx2.request_repaint();
                });
            if spawned.is_ok() { self.rx = Some(rx); }
        }
        if let Some(rx) = &self.rx {
            if let Ok(levels) = rx.try_recv() {
                self.levels = levels;
                self.rx = None;
            }
        }
        if let Some(rx) = &self.full_rx {
            if let Ok(tex) = rx.try_recv() {
                self.full = Some(tex);
                self.full_rx = None;
            }
        }
    }

    /// Release what isn't needed (call now and then with egui time; cheap).
    pub fn trim(&mut self, now: f64) {
        if self.full.is_some() && now - self.full_wanted_at > FULL_KEEP_SECS {
            self.full = None;
        }
        if self.started && self.shown_at > 0.0 && now - self.shown_at > IDLE_RELEASE_SECS {
            self.levels.clear();
            self.full = None;
            self.rx = None;
            self.full_rx = None;
            self.started = false;
        }
    }

    /// Start decoding the full level (once), off the UI thread.
    fn want_full(&mut self, ctx: &egui::Context) {
        self.full_wanted_at = ctx.input(|i| i.time);
        if self.full.is_some() || self.full_rx.is_some() { return; }
        let (tx, rx) = mpsc::channel();
        let ctx2 = ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("world_map_full".into())
            .spawn(move || {
                let Some(img) = decode() else { return };
                let _ = tx.send(upload(&ctx2, "world_map", &img));
                ctx2.request_repaint();
            });
        if spawned.is_ok() { self.full_rx = Some(rx); }
    }

    /// True once the texture pyramid is available.
    pub fn is_ready(&self) -> bool { !self.levels.is_empty() }

    /// Paint the map texture into the current projection.
    ///
    /// The caller provides the equirectangular projection parameters
    /// (centre, full-map pixel width/height) so the texture aligns with
    /// the lat/lon grid and node positions already computed in `app.rs`.
    ///
    /// The `painter` is expected to be clipped to `visible_rect`, so
    /// any portion of the texture outside the viewport is discarded
    /// automatically by egui.
    ///
    /// `full_rect` is the whole world (−180..180 × 90..−90) in screen space;
    /// the smallest pyramid level at least ~as wide as it (in physical pixels)
    /// is used, so minification stays ≤ ~1.1× and never aliases.
    pub fn render(&mut self, painter: &egui::Painter, full_rect: egui::Rect, tint: egui::Color32) {
        if self.levels.is_empty() { return; }
        let px_w = full_rect.width() * painter.ctx().pixels_per_point();
        let largest = self.levels.last().map_or(0.0, |t| t.size()[0] as f32);
        // Wider than the 3840 level can cover: the full level (decoded on
        // demand; the 3840 level stands in until it lands).
        if px_w * 0.9 > largest { self.want_full(painter.ctx()); }
        let tex = self.levels.iter()
            .find(|t| t.size()[0] as f32 >= px_w * 0.9)
            .or(self.full.as_ref())
            .or(self.levels.last());
        if let Some(tex) = tex {
            // Identity UVs — the painter clip discards the off-viewport part.
            painter.image(
                tex.id(),
                full_rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                tint,
            );
        }
    }
}

fn upload(ctx: &egui::Context, name: &str, img: &image::RgbaImage) -> egui::TextureHandle {
    let (w, h) = img.dimensions();
    let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    ctx.load_texture(name, ci, egui::TextureOptions::LINEAR)
}
