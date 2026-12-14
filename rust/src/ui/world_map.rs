//! World-map texture – rendered from Natural Earth 10m vector data, then
//! engraved: land as a flat warm ground with a coast rim, faint seabed
//! contours offshore.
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

/// The land mask's resolution (cells; 4 per degree).
const MASK_W: usize = 1440;
const MASK_H: usize = 720;

/// Signed distance to the coast in mask cells (negative on land), from the
/// basemap: its land is drawn green (G ≈ 20), its sea near black-blue (G ≤ 5).
fn coast_field(img: &image::RgbaImage) -> Vec<f32> {
    let (w, h) = img.dimensions();
    let mut land = vec![false; MASK_W * MASK_H];
    for y in 0..MASK_H {
        for x in 0..MASK_W {
            // A 3×3 vote inside the cell, so coastline and grid strokes don't flip it.
            let mut votes = 0;
            for (fx, fy) in [(0.25, 0.25), (0.5, 0.25), (0.75, 0.25), (0.25, 0.5), (0.5, 0.5), (0.75, 0.5), (0.25, 0.75), (0.5, 0.75), (0.75, 0.75)] {
                let px = (((x as f32 + fx) / MASK_W as f32) * w as f32) as u32;
                let py = (((y as f32 + fy) / MASK_H as f32) * h as f32) as u32;
                let p = img.get_pixel(px.min(w - 1), py.min(h - 1)).0;
                if p[1] >= 12 && (p[2] as i32) <= p[1] as i32 + 3 { votes += 1; }
            }
            land[y * MASK_W + x] = votes >= 5;
        }
    }
    // Lakes are land for the contours (board D draws seabed lines offshore
    // only): water the open sea can't reach from the map's edge.
    let mut sea = vec![false; MASK_W * MASK_H];
    let mut stack: Vec<usize> = Vec::new();
    for x in 0..MASK_W { for y in [0, MASK_H - 1] { stack.push(y * MASK_W + x); } }
    for y in 0..MASK_H { for x in [0, MASK_W - 1] { stack.push(y * MASK_W + x); } }
    while let Some(i) = stack.pop() {
        if land[i] || sea[i] { continue; }
        sea[i] = true;
        let (x, y) = (i % MASK_W, i / MASK_W);
        // East–west wraps (the map is a cylinder).
        stack.push(y * MASK_W + (x + 1) % MASK_W);
        stack.push(y * MASK_W + (x + MASK_W - 1) % MASK_W);
        if y > 0 { stack.push(i - MASK_W); }
        if y + 1 < MASK_H { stack.push(i + MASK_W); }
    }
    for i in 0..land.len() { if !sea[i] { land[i] = true; } }
    // Specks (islets under 12 cells) don't get rings: they'd pepper the sea.
    let mut seen = vec![false; MASK_W * MASK_H];
    for start in 0..land.len() {
        if !land[start] || seen[start] { continue; }
        let mut comp = vec![start];
        seen[start] = true;
        let mut k = 0;
        while k < comp.len() {
            let i = comp[k]; k += 1;
            let (x, y) = (i % MASK_W, i / MASK_W);
            let mut nb = vec![y * MASK_W + (x + 1) % MASK_W, y * MASK_W + (x + MASK_W - 1) % MASK_W];
            if y > 0 { nb.push(i - MASK_W); }
            if y + 1 < MASK_H { nb.push(i + MASK_W); }
            for j in nb { if land[j] && !seen[j] { seen[j] = true; comp.push(j); } }
        }
        if comp.len() < 12 { for i in comp { land[i] = false; } }
    }
    let inf = 1e20_f64;
    let mut to_land: Vec<f64> = land.iter().map(|&l| if l { 0.0 } else { inf }).collect();
    let mut to_sea: Vec<f64> = land.iter().map(|&l| if l { inf } else { 0.0 }).collect();
    crate::ui::crt::edt_2d(&mut to_land, MASK_W, MASK_H);
    crate::ui::crt::edt_2d(&mut to_sea, MASK_W, MASK_H);
    (0..MASK_W * MASK_H).map(|i| (to_land[i].sqrt() - to_sea[i].sqrt()) as f32).collect()
}

/// Engrave one pyramid level: land as a flat warm ground with a bright coast
/// rim, the sea the plate's own colour with two faint seabed contours that
/// follow the coast outward and fade. Line widths are in this level's pixels, so the
/// level the renderer picks (≈ 1 texel per screen pixel) stays crisp.
fn engrave(field: &[f32], w: u32, h: u32) -> image::RgbaImage {
    let mut out = image::RgbaImage::new(w, h);
    let gold = [198.0_f32, 172.0, 96.0]; // theme::P_PHOSPHOR
    let cell_per_px = MASK_W as f32 / w as f32;
    let sample = |u: f32, v: f32| -> f32 {
        let x = (u * MASK_W as f32 - 0.5).clamp(0.0, (MASK_W - 2) as f32);
        let y = (v * MASK_H as f32 - 0.5).clamp(0.0, (MASK_H - 2) as f32);
        let (x0, y0) = (x as usize, y as usize);
        let (fx, fy) = (x - x0 as f32, y - y0 as f32);
        let at = |xx: usize, yy: usize| field[yy * MASK_W + xx];
        let a = at(x0, y0) + (at(x0 + 1, y0) - at(x0, y0)) * fx;
        let b = at(x0, y0 + 1) + (at(x0 + 1, y0 + 1) - at(x0, y0 + 1)) * fx;
        a + (b - a) * fy
    };
    let half_line = 0.5 * cell_per_px.max(0.25) * 1.15;
    for y in 0..h {
        for x in 0..w {
            let d = sample((x as f32 + 0.5) / w as f32, (y as f32 + 0.5) / h as f32);
            // The sea is the plate itself (theme::COLOR_BG).
            let mut c = [11.0_f32, 10.0, 8.0];
            let mut a = 0.0_f32;
            if d < 0.0 {
                // Land: a flat warm ground one step above the sea, with a
                // thin bright rim along the coast. (It was fine diagonal
                // hatching, which shimmered under the markers and arcs.)
                c = [31.0, 28.0, 19.0];
                a = 0.28 * (1.0 + d / (1.6 * cell_per_px.max(0.25))).clamp(0.0, 1.0);
            } else if d < 14.0 {
                // Sea: two faint contours (1° and 2° out), fading.
                let k = (d / 4.0).round() * 4.0;
                if k >= 4.0 {
                    let dist = (d - k).abs();
                    if dist < half_line {
                        a = 0.13 * (1.0 - k / 14.0);
                    }
                }
            }
            let px = [c[0] + (gold[0] - c[0]) * a, c[1] + (gold[1] - c[1]) * a, c[2] + (gold[2] - c[2]) * a];
            out.put_pixel(x, y, image::Rgba([px[0] as u8, px[1] as u8, px[2] as u8, 255]));
        }
    }
    out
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
                    let field = coast_field(&img);
                    let mut levels = Vec::new();
                    // Each level engraved at its own size, smallest first.
                    for div in [4u32, 2] {
                        if w / div >= 256 {
                            let lvl = engrave(&field, w / div, h / div);
                            levels.push(upload(&ctx2, &format!("world_map_{}", w / div), &lvl));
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
                let (w, h) = img.dimensions();
                let lvl = engrave(&coast_field(&img), w, h);
                let _ = tx.send(upload(&ctx2, "world_map", &lvl));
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
