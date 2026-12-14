//! CRT visual effects for egui — boot animation, scanlines, noise,
//! phosphor glow title bar.

use eframe::egui;

use crate::ui::theme;

// Embedded assets
static FINGER_PNG: &[u8] = include_bytes!("../../assets/middlefinger.png");

/// Decode a PNG byte slice and upload it as an egui texture.
#[allow(dead_code)] // generic PNG→texture helper, kept alongside the embedded assets
fn load_png_texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> egui::TextureHandle {
    let img = image::load_from_memory(bytes)
        .expect("failed to decode PNG")
        .to_rgba8();
    let (w, h) = img.dimensions();
    let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    ctx.load_texture(name, ci, egui::TextureOptions::LINEAR)
}

/// Decode a PNG, neutralise green fringe on semi-transparent edge pixels
/// (artifact from GIMP background removal), then upload as a texture.
fn load_png_texture_defringe(ctx: &egui::Context, name: &str, bytes: &[u8]) -> egui::TextureHandle {
    let mut img = image::load_from_memory(bytes)
        .expect("failed to decode PNG")
        .to_rgba8();
    // For semi-transparent pixels, cap the green channel to max(R, B)
    // to eliminate the green halo left by imperfect alpha extraction.
    for pixel in img.pixels_mut() {
        let [r, g, b, a] = pixel.0;
        if a > 0 && a < 250 {
            let cap = r.max(b);
            if g > cap {
                pixel.0[1] = cap;
            }
        }
    }
    let (w, h) = img.dimensions();
    let ci = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    ctx.load_texture(name, ci, egui::TextureOptions::LINEAR)
}

// ── The intro: "the watch begins" ──────────────────────────────────
//
// One fragment shader (through egui_glow's paint callback) draws the plate:
// the tube ignites, the mascot is engraved wrist to fingertip in scanlines
// that lift with its own light (line width is the only brightness), the
// fingertip lights and pings, the circuits light up as the checks land, red
// isobars press in when a foe is live, and at the end the same contour field
// parts outward to show the app underneath. egui draws the words on top:
// the wordmark, one line per REAL check (no unconditional [OK]s), and the
// answer. Any key or click skips to the opening. ~3.5 s on the first run of
// a version, ~1.2 s after; nothing runs once it is done.

use std::sync::{Arc, Mutex};
use eframe::glow;
use eframe::glow::HasContext;

/// What the app knows at startup, for the checklist.
pub struct BootStats {
    pub friend_count:       usize,
    pub foe_count:          usize,
    pub blocklist_entries:  usize,
    pub blocklist_lists:    usize,
    pub db_record_count:    usize,
    /// Running as Administrator (firewall control works).
    pub elevated:           bool,
    /// Windows event tracing is live (per-flow bytes, DNS).
    pub etw_live:           bool,
    /// The GeoIP database's name, if one is installed.
    pub geoip:              Option<String>,
    /// Age of the oldest threat list, in days.
    pub intel_age_days:     Option<f64>,
    /// This version's intro was seen before: play the short one.
    pub short:              bool,
}

/// The answer the intro ends on — the app's live posture.
pub struct BootVerdict {
    pub head:  String,
    pub sub:   String,
    pub color: egui::Color32,
    /// Something hostile is live: red pressure on the plate.
    pub foe:   bool,
}

struct CheckRow { name: &'static str, detail: String, state: &'static str, good: bool }

/// Beat times (seconds from the start).
#[derive(Clone, Copy)]
struct Beats {
    total: f32, ign: (f32, f32), eng: (f32, f32), led: f32, ping: f32, word: (f32, f32),
    tag: f32, row_at: f32, row_gap: f32, row_res: f32, wir: (f32, f32), foe: (f32, f32),
    verdict: f32, open: (f32, f32),
}

const FULL: Beats = Beats { total: 3.45, ign: (0.0, 0.35), eng: (0.32, 1.35), led: 1.35, ping: 1.4, word: (0.55, 1.15),
    tag: 1.05, row_at: 1.15, row_gap: 0.18, row_res: 0.14, wir: (1.15, 2.2), foe: (2.2, 2.75), verdict: 2.25, open: (2.75, 3.45) };
const SHORT: Beats = Beats { total: 1.15, ign: (0.0, 0.12), eng: (0.06, 0.32), led: 0.3, ping: 0.33, word: (0.06, 0.06),
    tag: 0.1, row_at: 0.16, row_gap: 0.0, row_res: 0.12, wir: (0.1, 0.34), foe: (0.34, 0.55), verdict: 0.4, open: (0.62, 1.15) };

/// The silhouette's distance field for one aspect ratio (encoded 16-bit in RG).
struct Field { w: usize, h: usize, rgba: Arc<Vec<u8>>, gen: u64, hand: [f32; 4], clr: [f32; 4], tip: [f32; 2], aspect: f32 }

/// GL objects, made inside the paint callback on first use.
struct GlIntro { program: glow::Program, vao: glow::VertexArray, vbo: glow::Buffer, img: glow::Texture, df: glow::Texture, df_gen: u64 }

/// Uniform values for one frame.
#[derive(Clone, Copy)]
struct Frame { t: f32, asp: f32, p: [f32; 4], q: [f32; 4], fade: f32 }

pub struct BootAnimation {
    rows:    Vec<CheckRow>,
    beats:   Beats,
    short:   bool,
    start:   Option<f64>,
    done:    bool,
    image:   Option<Arc<(Vec<u8>, u32, u32)>>,
    field:   Option<Field>,
    gl:      Arc<Mutex<Option<GlIntro>>>,
    failed:  Arc<Mutex<bool>>,
    /// Preview only: hold the intro at this moment.
    held:    Option<f32>,
    /// Where the dashboard's hero title sits (the verdict flies there), and its size.
    target:  Option<(egui::Pos2, f32)>,
}

/// Where the hand and the words sit (fractions of the window).
const BLOCK: [f32; 4] = [0.52, 0.19, 0.436, 0.61]; // left, top, width, height

impl BootAnimation {
    pub fn new(stats: BootStats) -> Self {
        let mut rows = Vec::new();
        rows.push(CheckRow { name: "Connection watch",
            detail: if stats.etw_live { "kernel events + polling \u{00B7} live".into() } else { "polling every second \u{00B7} kernel events off".into() },
            state: "LIVE", good: true });
        let (lists_detail, lists_state, lists_good) = if stats.blocklist_entries == 0 {
            ("none loaded \u{00B7} update them in Actions".to_string(), "NONE", false)
        } else {
            let age = stats.intel_age_days.map(|d| format!(" \u{00B7} {:.0} days old", d)).unwrap_or_default();
            let stale = stats.intel_age_days.map_or(false, |d| d > 30.0);
            (format!("{} lists \u{00B7} {} entries{}", stats.blocklist_lists, group_digits(stats.blocklist_entries), age),
             if stale { "STALE" } else { "READY" }, !stale)
        };
        rows.push(CheckRow { name: "Threat lists", detail: lists_detail, state: lists_state, good: lists_good });
        rows.push(CheckRow { name: "Your rules", detail: format!("{} friends \u{00B7} {} foes", stats.friend_count, stats.foe_count), state: "LOADED", good: true });
        rows.push(match &stats.geoip {
            Some(n) => CheckRow { name: "Map", detail: format!("{} \u{00B7} on this machine", n), state: "READY", good: true },
            None => CheckRow { name: "Map", detail: "no GeoIP database \u{00B7} places unknown".into(), state: "OFF", good: false },
        });
        rows.push(CheckRow { name: "History", detail: format!("{} records kept", group_digits(stats.db_record_count)), state: "LOADED", good: true });
        rows.push(if stats.elevated {
            CheckRow { name: "Firewall control", detail: "block \u{00B7} kick \u{00B7} freeze".into(), state: "READY", good: true }
        } else {
            CheckRow { name: "Firewall control", detail: "needs admin \u{00B7} watching only".into(), state: "OFF", good: false }
        });
        if stats.short {
            let ok = rows.iter().filter(|r| r.good).count();
            let first_bad = rows.iter().find(|r| !r.good).map(|r| format!(" \u{00B7} {} {}", r.name.to_lowercase(), r.detail));
            rows = vec![CheckRow { name: "Sensors", detail: format!("{} of {} ready{}", ok, rows.len(), first_bad.unwrap_or_default()),
                state: if ok == rows.len() { "READY" } else { "LIMITED" }, good: ok == rows.len() }];
        }
        Self { rows, beats: if stats.short { SHORT } else { FULL }, short: stats.short, start: None, done: false,
               image: None, field: None, gl: Arc::new(Mutex::new(None)), failed: Arc::new(Mutex::new(false)), held: None,
               target: None }
    }

    pub fn is_done(&self) -> bool { self.done }

    /// Skip straight to done (the "off" setting, and the preview harness).
    pub fn force_done(&mut self) { self.done = true; }

    /// The dashboard hero title's top-left and type size: the verdict lands there.
    pub fn set_target(&mut self, at: egui::Pos2, size: f32) { self.target = Some((at, size)); }


    /// Hold the intro at `t` seconds (preview harness screenshots).
    pub fn hold_at(&mut self, t: f32) { self.held = Some(t.clamp(0.0, self.beats.total - 0.01)); }

    /// Before the opening the intro covers the window; during it the app is
    /// drawn underneath and the plate parts over it.
    pub fn covers_app(&self, ctx: &egui::Context) -> bool {
        if let Some(h) = self.held { return h < self.beats.open.0; }
        match self.start {
            None => true,
            Some(s) => ((ctx.input(|i| i.time) - s) as f32) < self.beats.open.0,
        }
    }

    /// Draw one frame of the intro over everything. Call every frame until
    /// `is_done`.
    pub fn show(&mut self, ctx: &egui::Context, verdict: &BootVerdict) {
        if self.done { return; }
        let now = ctx.input(|i| i.time);
        let start = *self.start.get_or_insert(now);
        let mut t = (now - start) as f32;
        let b = self.beats;
        // Any key or click jumps to the opening; nothing is lost.
        let skip = ctx.input(|i| i.events.iter().any(|e| matches!(e,
            egui::Event::Key { pressed: true, .. } | egui::Event::PointerButton { pressed: true, .. })));
        if skip && t < b.open.0 && self.held.is_none() {
            self.start = Some(now - b.open.0 as f64);
            t = b.open.0;
        }
        if let Some(h) = self.held { t = h; }
        if t >= b.total { self.done = true; return; }
        ctx.request_repaint();

        let screen = ctx.screen_rect();
        let p = ctx.layer_painter(egui::LayerId::new(egui::Order::Foreground, egui::Id::new("intro_plate")));
        let pr = |a: f32, z: f32| if z <= a { if t >= a { 1.0 } else { 0.0 } } else { ((t - a) / (z - a)).clamp(0.0, 1.0) };
        let io = |k: f32| if k < 0.5 { 2.0 * k * k } else { 1.0 - (-2.0 * k + 2.0).powi(2) / 2.0 };
        let opn = io(pr(b.open.0, b.open.1));
        let out = 1.0 - pr(b.open.0, b.open.0 + 0.25);

        // ── The plate (shader), or a plain black fade if GL isn't there ──
        let gl_ok = !*self.failed.lock().unwrap();
        if gl_ok {
            self.ensure_field(screen);
            let f = self.field.as_ref().unwrap();
            let frame = Frame {
                t, asp: screen.width() / screen.height().max(1.0),
                p: [pr(b.ign.0, b.ign.1), io(pr(b.eng.0, b.eng.1)), pr(b.wir.0, b.wir.1), opn],
                q: [pr(b.led, b.led + 0.12), if t > b.ping { t - b.ping } else { -1.0 },
                    if t > b.ping + 0.35 && !self.short { t - b.ping - 0.35 } else { -1.0 },
                    if verdict.foe { io(pr(b.foe.0, b.foe.1)) } else { 0.0 }],
                fade: 1.0,
            };
            let gl_state = self.gl.clone();
            let failed = self.failed.clone();
            let img = self.image.clone().unwrap();
            let df = (f.w, f.h, f.rgba.clone(), f.gen, f.hand, f.clr, f.tip);
            p.add(egui::PaintCallback {
                rect: screen,
                callback: Arc::new(eframe::egui_glow::CallbackFn::new(move |info, painter| {
                    let gl = painter.gl();
                    let mut st = gl_state.lock().unwrap();
                    if st.is_none() {
                        match unsafe { GlIntro::create(gl, &img) } {
                            Ok(s) => *st = Some(s),
                            Err(e) => { log::warn!("intro shader: {}", e); *failed.lock().unwrap() = true; return; }
                        }
                    }
                    if let Some(s) = st.as_mut() {
                        unsafe { s.draw(gl, &info, &df, frame) };
                    }
                })),
            });
        } else {
            let a = (1.0 - opn).clamp(0.0, 1.0);
            p.rect_filled(screen, 0.0, theme::COLOR_BG.gamma_multiply(a));
        }

        // ── The words ──
        let h = screen.height();
        let blk = egui::Rect::from_min_size(
            egui::pos2(screen.left() + screen.width() * BLOCK[0], screen.top() + h * BLOCK[1]),
            egui::vec2(screen.width() * BLOCK[2], h * BLOCK[3]));
        let k = (h / 774.0).clamp(0.7, 1.6);
        let fade_in = |a: f32| pr(a, a + 0.14) * out;
        let mut y = blk.top();
        // Wordmark: decodes left to right.
        {
            let full = "THOUGHTSLAYER";
            let kw = pr(b.word.0, b.word.1);
            let s: String = if t < b.word.0 { String::new() } else if kw >= 1.0 { full.to_string() } else {
                let n = (kw * full.len() as f32) as usize;
                let glyphs = b"<>/\\|#%+=*01X";
                let fr = (t * 30.0) as usize;
                full.chars().enumerate().map(|(i, c)| if i < n { c } else if i < n + 4 { glyphs[(i * 7 + fr * 13) % glyphs.len()] as char } else { ' ' }).collect()
            };
            if !s.trim().is_empty() {
                let col = theme::COLOR_GOLD_BRIGHT.gamma_multiply(out);
                let g = theme::spaced(&p, &s, theme::display(96.0 * k), col, 96.0 * k * 0.03);
                let pos = egui::pos2(blk.left(), y);
                p.galley_with_override_text_color(pos - egui::vec2(1.0, 0.0), g.clone(), theme::P_FRINGE_RED.gamma_multiply(out));
                p.galley_with_override_text_color(pos + egui::vec2(1.0, 0.0), g.clone(), theme::P_FRINGE_CYAN.gamma_multiply(out));
                p.galley(pos, g, col);
            }
            y += 84.0 * k;
        }
        let a = fade_in(b.tag);
        if a > 0.0 {
            let g = theme::spaced(&p, "WATCHING THIS MACHINE \u{00B7} NOTHING LEAVES IT", theme::strong(12.0 * k), theme::COLOR_TEXT_2.gamma_multiply(a), 2.4 * k);
            p.galley(egui::pos2(blk.left() + (1.0 - a) * -8.0, y + 14.0 * k), g, theme::COLOR_TEXT_2);
        }
        y += 14.0 * k + 18.0 * k + 24.0 * k;
        p.hline(blk.left()..=blk.right(), y, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR.gamma_multiply(fade_in(b.row_at - 0.15))));
        for (i, r) in self.rows.iter().enumerate() {
            let at = b.row_at + i as f32 * b.row_gap;
            let a = fade_in(at);
            let row = egui::Rect::from_min_size(egui::pos2(blk.left() + (1.0 - a) * -8.0, y), egui::vec2(blk.width(), 34.0 * k));
            y += 34.0 * k;
            if a <= 0.0 { continue; }
            let landed = t >= at + b.row_res;
            let col = if r.good { theme::EVIDENCE_POS } else { theme::SEV_MEDIUM };
            let cy = row.center().y;
            if landed {
                let m = if r.good { theme::Mark::Friend } else { theme::Mark::Unknown };
                theme::paint_mark(&p, egui::pos2(row.left() + 6.0, cy), 9.0 * k, m, col.gamma_multiply(a));
            } else {
                p.circle_stroke(egui::pos2(row.left() + 6.0, cy), 4.5 * k, egui::Stroke::new(1.0_f32, theme::COLOR_TEXT_DIM.gamma_multiply(a)));
            }
            p.text(egui::pos2(row.left() + 22.0 * k, cy), egui::Align2::LEFT_CENTER, r.name, theme::strong(13.0 * k), theme::COLOR_TEXT.gamma_multiply(a));
            let st = if landed { r.state } else { "CHECKING" };
            let sg = theme::spaced(&p, st, theme::strong(10.5 * k), if landed { col } else { theme::COLOR_TEXT_DIM }.gamma_multiply(a), 1.4 * k);
            let sx = row.right() - sg.size().x;
            p.galley(egui::pos2(sx, cy - sg.size().y / 2.0), sg, col);
            let mut job = egui::text::LayoutJob::single_section(r.detail.clone(),
                egui::TextFormat { font_id: theme::mono(12.0 * k), color: theme::COLOR_TEXT_2.gamma_multiply(a), ..Default::default() });
            job.wrap = egui::text::TextWrapping::truncate_at_width((sx - row.left() - 172.0 * k - 12.0).max(40.0));
            let dg = p.layout_job(job);
            p.galley(egui::pos2(row.left() + 172.0 * k, cy - dg.size().y / 2.0), dg, theme::COLOR_TEXT_2);
            p.hline(row.left()..=row.right(), row.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::P_PHOSPHOR.gamma_multiply(0.08 * a)));
        }
        // The answer: it lands, then rises toward where the dashboard says it.
        let va = pr(b.verdict, b.verdict + 0.18);
        if va > 0.0 {
            let fly = io(pr(b.open.0, b.open.1));
            let (to, to_size) = self.target.unwrap_or((egui::pos2(screen.left() + 40.0, screen.top() + theme::TITLE_BAR_HEIGHT + 70.0), 39.0 * k));
            let size = 52.0 * k + (to_size - 52.0 * k) * fly;
            let from = egui::pos2(blk.left(), y + 26.0 * k);
            let pos = from + (to - from) * fly;
            let a = va * (1.0 - pr(b.open.1 - 0.2, b.open.1));
            let g = p.layout_no_wrap(verdict.head.clone(), theme::display(size), verdict.color.gamma_multiply(a));
            p.galley(pos, g, verdict.color);
            let sa = fade_in(b.verdict + 0.08);
            if sa > 0.0 {
                let mut job = egui::text::LayoutJob::single_section(verdict.sub.clone(),
                    egui::TextFormat { font_id: theme::mono(13.0 * k), color: theme::COLOR_TEXT_2.gamma_multiply(sa), ..Default::default() });
                job.wrap.max_width = blk.width();
                let sg = p.layout_job(job);
                p.galley(egui::pos2(blk.left(), y + 26.0 * k + 52.0 * k + 8.0), sg, theme::COLOR_TEXT_2);
            }
        }
        // Corners: the version, and how to skip.
        let ver = format!("v{} \u{00B7} {}", env!("CARGO_PKG_VERSION"), if self.short { "short intro" } else { "full intro" });
        // Each on a small dark plate so the contours don't run through it.
        let vg = theme::spaced(&p, &ver.to_uppercase(), theme::strong(11.0), theme::COLOR_TEXT_2.gamma_multiply(out), 1.4);
        let vr = egui::Rect::from_min_size(screen.min + egui::vec2(16.0, 14.0), vg.size() + egui::vec2(16.0, 10.0));
        p.rect_filled(vr, 3.0, theme::COLOR_BG.gamma_multiply(0.92 * out));
        p.galley(vr.min + egui::vec2(8.0, 5.0), vg, theme::COLOR_TEXT_2);
        let hg = theme::spaced(&p, "ANY KEY OR CLICK TO SKIP", theme::strong(11.0), theme::COLOR_TEXT_2.gamma_multiply(out), 1.4);
        let hr = egui::Rect::from_min_size(egui::pos2(screen.right() - 16.0 - hg.size().x - 16.0, screen.bottom() - 14.0 - hg.size().y - 10.0), hg.size() + egui::vec2(16.0, 10.0));
        p.rect_filled(hr, 3.0, theme::COLOR_BG.gamma_multiply(0.92 * out));
        p.galley(hr.min + egui::vec2(8.0, 5.0), hg, theme::COLOR_TEXT_2);
        if !gl_ok { return; }
        // The scanlines ride on top, as everywhere.
        if out > 0.0 { paint_scanlines(&p, screen); }
    }

    /// The mascot's pixels and the silhouette's distance field for this
    /// window shape (made once; again only if the shape changes a lot).
    fn ensure_field(&mut self, screen: egui::Rect) {
        if self.image.is_none() {
            let img = image::load_from_memory(FINGER_PNG).map(|i| i.to_rgba8()).ok();
            self.image = Some(Arc::new(match img {
                Some(i) => { let (w, h) = i.dimensions(); (i.into_raw(), w, h) }
                None => (vec![0, 0, 0, 0], 1, 1),
            }));
        }
        let aspect = screen.width() / screen.height().max(1.0);
        if self.field.as_ref().map_or(false, |f| (f.aspect - aspect).abs() < 0.02) { return; }
        let gen = self.field.as_ref().map_or(1, |f| f.gen + 1);
        let img = self.image.clone().unwrap();
        let (iw, ih) = (img.1 as f32, img.2 as f32);
        // The hand: 1.06 window heights tall, its centre a quarter across, wrist at the bottom.
        let hh = 1.06_f32;
        let wuv = hh * (iw / ih) / aspect;
        let hand = [0.255 - wuv / 2.0, 1.0 - hh, wuv, hh];
        let tip = [(hand[0] + 0.506 * wuv) * aspect, hand[1] + 0.160 * hh];
        let pad = 0.018_f32;
        let clr = [(BLOCK[0] + BLOCK[2] / 2.0) * aspect, BLOCK[1] + BLOCK[3] / 2.0, BLOCK[2] / 2.0 * aspect + pad, BLOCK[3] / 2.0 + pad];
        let w = 480usize;
        let h = ((w as f32 / aspect).round() as usize).clamp(120, 480);
        let mut inside = vec![false; w * h];
        for y in 0..h {
            for x in 0..w {
                let u = (x as f32 + 0.5) / w as f32;
                let v = (y as f32 + 0.5) / h as f32;
                let hu = (u - hand[0]) / hand[2];
                let hv = (v - hand[1]) / hand[3];
                let mut on = false;
                if (0.0..1.0).contains(&hu) && (0.0..1.0).contains(&hv) {
                    let px = ((hu * iw) as usize).min(img.1 as usize - 1);
                    let py = ((hv * ih) as usize).min(img.2 as usize - 1);
                    on = img.0.get((py * img.1 as usize + px) * 4 + 3).map_or(false, |&a| a > 127);
                }
                if !on && u >= BLOCK[0] - pad / aspect && u <= BLOCK[0] + BLOCK[2] + pad / aspect
                    && v >= BLOCK[1] - pad && v <= BLOCK[1] + BLOCK[3] + pad { on = true; }
                inside[y * w + x] = on;
            }
        }
        let inf = 1e20_f64;
        let mut fo: Vec<f64> = inside.iter().map(|&i| if i { 0.0 } else { inf }).collect();
        let mut fi: Vec<f64> = inside.iter().map(|&i| if i { inf } else { 0.0 }).collect();
        edt_2d(&mut fo, w, h);
        edt_2d(&mut fi, w, h);
        let mut rgba = vec![0u8; w * h * 4];
        for i in 0..w * h {
            let d = (fo[i].sqrt() - fi[i].sqrt()) / h as f64; // window heights
            let v = (((d + 0.25) / 1.5).clamp(0.0, 1.0) * 65535.0).round() as u32;
            rgba[i * 4] = (v >> 8) as u8;
            rgba[i * 4 + 1] = (v & 255) as u8;
            rgba[i * 4 + 3] = 255;
        }
        self.field = Some(Field { w, h, rgba: Arc::new(rgba), gen, hand, clr, tip, aspect });
    }
}

/// "41234" → "41,234".
fn group_digits(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 { out.push(','); }
        out.push(c);
    }
    out
}

/// Exact squared Euclidean distance transform (Felzenszwalb & Huttenlocher),
/// in place: 0 marks the features, `inf` everything else.
pub(crate) fn edt_2d(f: &mut [f64], w: usize, h: usize) {
    let n = w.max(h);
    let (mut g, mut d) = (vec![0.0; n], vec![0.0; n]);
    let (mut v, mut z) = (vec![0usize; n], vec![0.0; n + 1]);
    let mut one = |g: &[f64], d: &mut [f64], len: usize| {
        let mut k = 0usize;
        v[0] = 0; z[0] = f64::NEG_INFINITY; z[1] = f64::INFINITY;
        for q in 1..len {
            let qf = q as f64;
            let mut s;
            loop {
                let vk = v[k] as f64;
                s = ((g[q] + qf * qf) - (g[v[k]] + vk * vk)) / (2.0 * qf - 2.0 * vk);
                if s <= z[k] && k > 0 { k -= 1; } else { break; }
            }
            if s <= z[k] { // k == 0 and still dominated
                v[0] = q; z[0] = f64::NEG_INFINITY; z[1] = f64::INFINITY; continue;
            }
            k += 1; v[k] = q; z[k] = s; z[k + 1] = f64::INFINITY;
        }
        k = 0;
        for q in 0..len {
            while z[k + 1] < q as f64 { k += 1; }
            let dq = q as f64 - v[k] as f64;
            d[q] = dq * dq + g[v[k]];
        }
    };
    for x in 0..w {
        for y in 0..h { g[y] = f[y * w + x]; }
        one(&g, &mut d, h);
        for y in 0..h { f[y * w + x] = d[y]; }
    }
    for y in 0..h {
        for x in 0..w { g[x] = f[y * w + x]; }
        one(&g, &mut d, w);
        for x in 0..w { f[y * w + x] = d[x]; }
    }
}

impl GlIntro {
    unsafe fn create(gl: &glow::Context, img: &(Vec<u8>, u32, u32)) -> Result<Self, String> {
        let ver = eframe::egui_glow::ShaderVersion::get(gl);
        let mut head = ver.version_declaration().to_string();
        if ver == eframe::egui_glow::ShaderVersion::Es100 { head.push_str("#extension GL_OES_standard_derivatives : enable\n"); }
        head.push_str(&format!("#define NEW_SHADER_INTERFACE {}\n", ver.is_new_shader_interface() as i32));
        if ver.is_embedded() { head.push_str("precision highp float;\n"); }
        let program = gl.create_program()?;
        let mut shaders = Vec::new();
        for (kind, src) in [(glow::VERTEX_SHADER, INTRO_VS), (glow::FRAGMENT_SHADER, INTRO_FS)] {
            let sh = gl.create_shader(kind)?;
            gl.shader_source(sh, &format!("{}{}", head, src));
            gl.compile_shader(sh);
            if !gl.get_shader_compile_status(sh) {
                let log = gl.get_shader_info_log(sh);
                gl.delete_shader(sh);
                gl.delete_program(program);
                return Err(log);
            }
            gl.attach_shader(program, sh);
            shaders.push(sh);
        }
        gl.bind_attrib_location(program, 0, "a_pos");
        gl.link_program(program);
        for sh in shaders { gl.detach_shader(program, sh); gl.delete_shader(sh); }
        if !gl.get_program_link_status(program) {
            let log = gl.get_program_info_log(program);
            gl.delete_program(program);
            return Err(log);
        }
        let vao = gl.create_vertex_array()?;
        gl.bind_vertex_array(Some(vao));
        let vbo = gl.create_buffer()?;
        gl.bind_buffer(glow::ARRAY_BUFFER, Some(vbo));
        let tri: [f32; 6] = [-1.0, -1.0, 3.0, -1.0, -1.0, 3.0];
        let bytes: Vec<u8> = tri.iter().flat_map(|f| f.to_le_bytes()).collect();
        gl.buffer_data_u8_slice(glow::ARRAY_BUFFER, &bytes, glow::STATIC_DRAW);
        gl.enable_vertex_attrib_array(0);
        gl.vertex_attrib_pointer_f32(0, 2, glow::FLOAT, false, 8, 0);
        gl.bind_vertex_array(None);
        let mk = |filter: u32| -> Result<glow::Texture, String> {
            let t = gl.create_texture()?;
            gl.bind_texture(glow::TEXTURE_2D, Some(t));
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MIN_FILTER, filter as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_MAG_FILTER, filter as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_S, glow::CLAMP_TO_EDGE as i32);
            gl.tex_parameter_i32(glow::TEXTURE_2D, glow::TEXTURE_WRAP_T, glow::CLAMP_TO_EDGE as i32);
            Ok(t)
        };
        let img_t = mk(glow::LINEAR)?;
        gl.pixel_store_i32(glow::UNPACK_ALIGNMENT, 1);
        gl.tex_image_2d(glow::TEXTURE_2D, 0, glow::RGBA as i32, img.1 as i32, img.2 as i32, 0, glow::RGBA, glow::UNSIGNED_BYTE, Some(&img.0));
        let df_t = mk(glow::NEAREST)?;
        Ok(Self { program, vao, vbo, img: img_t, df: df_t, df_gen: 0 })
    }

    #[allow(clippy::type_complexity)]
    unsafe fn draw(&mut self, gl: &glow::Context, info: &egui::PaintCallbackInfo,
                   df: &(usize, usize, Arc<Vec<u8>>, u64, [f32; 4], [f32; 4], [f32; 2]), f: Frame) {
        let _ = self.vbo;
        if self.df_gen != df.3 {
            gl.bind_texture(glow::TEXTURE_2D, Some(self.df));
            gl.pixel_store_i32(glow::UNPACK_ALIGNMENT, 1);
            gl.tex_image_2d(glow::TEXTURE_2D, 0, glow::RGBA as i32, df.0 as i32, df.1 as i32, 0, glow::RGBA, glow::UNSIGNED_BYTE, Some(&df.2));
            self.df_gen = df.3;
        }
        let vp = info.viewport_in_pixels();
        gl.use_program(Some(self.program));
        let u = |n: &str| gl.get_uniform_location(self.program, n);
        gl.uniform_2_f32(u("uOrigin").as_ref(), vp.left_px as f32, vp.from_bottom_px as f32);
        gl.uniform_2_f32(u("uRes").as_ref(), vp.width_px as f32, vp.height_px as f32);
        gl.uniform_1_f32(u("uT").as_ref(), f.t);
        gl.uniform_1_f32(u("uAsp").as_ref(), f.asp);
        gl.uniform_1_i32(u("uImg").as_ref(), 0);
        gl.uniform_1_i32(u("uDF").as_ref(), 1);
        gl.uniform_2_f32(u("uDFRes").as_ref(), df.0 as f32, df.1 as f32);
        gl.uniform_4_f32(u("uHand").as_ref(), df.4[0], df.4[1], df.4[2], df.4[3]);
        gl.uniform_4_f32(u("uClr").as_ref(), df.5[0], df.5[1], df.5[2], df.5[3]);
        gl.uniform_2_f32(u("uTip").as_ref(), df.6[0], df.6[1]);
        gl.uniform_4_f32(u("uP").as_ref(), f.p[0], f.p[1], f.p[2], f.p[3]);
        gl.uniform_4_f32(u("uQ").as_ref(), f.q[0], f.q[1], f.q[2], f.q[3]);
        gl.uniform_1_f32(u("uFade").as_ref(), f.fade);
        gl.active_texture(glow::TEXTURE0);
        gl.bind_texture(glow::TEXTURE_2D, Some(self.img));
        gl.active_texture(glow::TEXTURE1);
        gl.bind_texture(glow::TEXTURE_2D, Some(self.df));
        gl.bind_vertex_array(Some(self.vao));
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
        gl.bind_vertex_array(None);
        gl.active_texture(glow::TEXTURE0);
    }
}

const INTRO_VS: &str = r#"
#if NEW_SHADER_INTERFACE
in vec2 a_pos;
#else
attribute vec2 a_pos;
#endif
void main() { gl_Position = vec4(a_pos, 0.0, 1.0); }
"#;

const INTRO_FS: &str = r#"
#if NEW_SHADER_INTERFACE
out vec4 out_color;
#define TEX texture
#else
#define out_color gl_FragColor
#define TEX texture2D
#endif
uniform vec2 uOrigin; uniform vec2 uRes; uniform float uT; uniform float uAsp;
uniform sampler2D uImg; uniform sampler2D uDF; uniform vec2 uDFRes;
uniform vec4 uHand; uniform vec4 uClr; uniform vec2 uTip;
uniform vec4 uP; uniform vec4 uQ; uniform float uFade;
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);vec2 u=f*f*(3.0-2.0*f);return mix(mix(hash(i),hash(i+vec2(1.0,0.0)),u.x),mix(hash(i+vec2(0.0,1.0)),hash(i+vec2(1.0,1.0)),u.x),u.y);}
float sq(float x){return x*x;}
float fbm(vec2 p){float s=0.0,a=0.5;for(int i=0;i<4;i++){s+=a*noise(p);p=p*2.03+17.1;a*=0.5;}return s;}
// Halftone lines: isolines of f every h, each as wide as lum asks.
float hatch(float f,float lum,float h,float g){float tri=abs(fract(f/h+0.5)-0.5)*2.0;return clamp((lum-tri)*h*0.5/g+0.5,0.0,1.0)*min(1.0,lum*h/g);}
float dec(vec2 st){vec4 c=TEX(uDF,st);return (c.r*65280.0+c.g*255.0)/65535.0*1.5-0.25;}
// Signed distance to the hand and the words (window heights), bilinear over a 16-bit field.
float field(vec2 uv){vec2 p=uv*uDFRes-0.5;vec2 i=floor(p);vec2 f=p-i;vec2 s=1.0/uDFRes;vec2 b=(i+0.5)*s;
 return mix(mix(dec(b),dec(b+vec2(s.x,0.0)),f.x),mix(dec(b+vec2(0.0,s.y)),dec(b+s),f.x),f.y);}
void main(){
 vec2 fc=gl_FragCoord.xy-uOrigin;
 vec2 uv=vec2(fc.x/uRes.x,1.0-fc.y/uRes.y);
 vec2 q=vec2(uv.x*uAsp,uv.y);
 float t=uT, ign=uP.x, eng=uP.y, wir=uP.z, opn=uP.w;
 float led=uQ.x, foe=uQ.w;
 vec3 gold=vec3(0.86,0.745,0.353), red=vec3(1.0,0.3,0.27);
 float n=fbm(q*7.0+vec2(0.0,t*0.05))-0.5;
 float F=field(uv);
 float Fw=F+n*0.008;
 float r=length(q-uTip), ping=0.0;
 if(uQ.y>0.0){float R=uQ.y*0.8;ping+=exp(-sq((r-R)/0.02))*exp(-uQ.y*1.3);}
 if(uQ.z>0.0){float R=uQ.z*0.8;ping+=0.6*exp(-sq((r-R)/0.02))*exp(-uQ.z*1.3);}
 float Ff=Fw*(1.0+0.06*sin(t*0.9-Fw*38.0))+ping*0.006;
 float g=max(fwidth(Ff),1e-5);
 vec2 cd=abs(q-uClr.xy)-uClr.zw; float dC=length(max(cd,0.0))+min(max(cd.x,cd.y),0.0);
 float clear=smoothstep(0.0,0.035,dC);
 float P=foe*exp(-dot(q-vec2(uAsp*1.04,0.3),q-vec2(uAsp*1.04,0.3))/0.12);
 float on=smoothstep(0.0,1.0,ign)*(0.35+0.65*smoothstep(0.0,0.5,eng));
 float lumF=(0.035+0.17*exp(-max(F,0.0)*5.0))*step(0.0,F)*on;
 lumF+=ping*0.45;
 lumF*=clear*(1.0-0.75*P);
 vec3 col=vec3(0.02,0.016,0.012);
 col+=hatch(Ff,clamp(lumF,0.0,0.85),0.024,g)*gold*(0.4+0.6*clamp(lumF*2.0,0.0,1.0));
 float fR=P*16.0-t*0.5; float lR=clamp(P*0.95,0.0,0.7)*clear;
 col+=hatch(fR,lR,1.0,max(fwidth(P*16.0),1e-4))*red*(0.4+0.6*lR);
 vec2 hu=(uv-uHand.xy)/uHand.zw;
 {
  float ih=step(0.0,hu.x)*step(hu.x,1.0)*step(0.0,hu.y)*step(hu.y,1.0);
  vec4 im=TEX(uImg,clamp(hu,0.0,1.0))*ih;
  float a=im.a;
  float Li=dot(im.rgb,vec3(0.3,0.55,0.15));
  float front=mix(1.02,0.1,eng);
  float shown=smoothstep(front-0.004,front+0.004,hu.y);
  float wet=exp(-sq((hu.y-front)/0.035))*step(0.001,eng)*step(eng,0.999);
  float base=pow(clamp(Li*1.3,0.0,1.0),0.85);
  float lumE=(0.07+0.93*base)*a*(1.0-smoothstep(0.7,1.0,hu.y));
  lumE*=1.0-(1.0-led)*0.85*exp(-dot(q-uTip,q-uTip)/0.0009);
  lumE=min(lumE*(1.0+0.7*wet),1.0);
  float fe=q.y-Li*0.011+n*0.0015;
  float e=hatch(fe,lumE,0.0068,max(fwidth(fe),1e-5))*shown;
  col*=1.0-0.8*a*shown;
  col+=e*mix(gold,vec3(1.0,0.96,0.86),smoothstep(0.55,0.95,base))*(0.55+0.45*base);
  float fa=max(fwidth(im.a),1e-4);
  float rim=(1.0-smoothstep(0.0,1.6,abs(im.a-0.5)/fa))*shown*(1.0-smoothstep(0.75,1.0,hu.y));
  col+=rim*gold*0.5+wet*a*gold*0.3;
  float amb=smoothstep(0.15,0.35,im.r-im.b)*smoothstep(0.45,0.75,im.r)*im.a;
  float thr=1.0-wir*1.05;
  float lit=smoothstep(thr-0.01,thr+0.01,hu.y), head=exp(-sq((hu.y-thr)/0.025))*step(0.001,wir)*step(wir,0.999);
  col+=amb*shown*(lit*0.8+head*1.6)*vec3(1.0,0.66,0.26);
 }
 col+=vec3(1.0,0.97,0.88)*led*(1.4*exp(-r*r/0.00035)+0.22*exp(-r*r/0.006));
 float hx=smoothstep(0.0,0.4,ign)*0.52, hy=smoothstep(0.3,1.0,ign)*0.52;
 float dx=abs(uv.x-0.5), dy=abs(uv.y-0.5);
 col*=(1.0-smoothstep(hx-0.01,hx,dx))*(1.0-smoothstep(hy-0.004,hy+0.004,dy));
 col+=exp(-sq((dy-hy)/0.0035))*(1.0-smoothstep(hx-0.06,hx,dx))*(1.0-smoothstep(0.55,1.0,ign))*vec3(1.0,0.9,0.62)*1.2;
 col+=(hash(gl_FragCoord.xy+fract(t*0.37)*91.0)-0.5)*0.02;
 col=clamp(col,0.0,1.0);
 float Ro=mix(-0.35,1.05,opn), fr=F+n*0.05;
 float keep=smoothstep(Ro-0.01,Ro+0.01,fr);
 float edge=exp(-sq((fr-Ro)/0.012))*step(0.001,opn)*step(opn,0.999);
 float A=max(keep,edge*0.9)*uFade;
 out_color=vec4((col*keep+vec3(1.0,0.86,0.45)*edge*0.9)*uFade,A);
}
"#;

// ── Hazard border ──────────────────────────────────────────────────

/// Paint a hazard-tape border (yellow/black diagonal stripes) around the window.
/// A vertical strip of hazard tape (yellow on dark diagonals) — the edge of
/// a banner that can't wait (remote control, clipboard swap).
pub fn paint_hazard_tape(p: &egui::Painter, strip: egui::Rect) {
    let p = p.with_clip_rect(strip);
    p.rect_filled(strip, 0.0, crate::ui::theme::HAZARD_DARK);
    let h = strip.height();
    let mut x = strip.left() - h;
    while x < strip.right() {
        p.add(egui::Shape::convex_polygon(vec![
            egui::pos2(x, strip.bottom()), egui::pos2(x + 6.0, strip.bottom()),
            egui::pos2(x + 6.0 + h, strip.top()), egui::pos2(x + h, strip.top()),
        ], crate::ui::theme::HAZARD_YELLOW, egui::Stroke::NONE));
        x += 12.0;
    }
}

pub fn paint_hazard_border(painter: &egui::Painter, rect: egui::Rect) {
    let bw = 3.0_f32; // border width (slim)
    let cycle = 10.0_f32;
    let sw = cycle / 2.0; // stripe width along border axis

    // 45% reduced intensity: original yellow rgb(195,165,45) -> lower alpha
    let yellow = egui::Color32::from_rgba_unmultiplied(175, 148, 40, 140);
    let dark = egui::Color32::from_rgba_unmultiplied(30, 25, 12, 140);

    // Define 4 border edge rectangles
    let top = egui::Rect::from_min_size(rect.left_top(), egui::vec2(rect.width(), bw));
    let bottom = egui::Rect::from_min_size(
        egui::pos2(rect.left(), rect.bottom() - bw),
        egui::vec2(rect.width(), bw),
    );
    let left = egui::Rect::from_min_size(rect.left_top(), egui::vec2(bw, rect.height()));
    let right = egui::Rect::from_min_size(
        egui::pos2(rect.right() - bw, rect.top()),
        egui::vec2(bw, rect.height()),
    );

    // All stripes go into ONE mesh (was ~800 separately tessellated
    // `convex_polygon`s, each with its own Vec, every frame). No clip rect is
    // needed: each parallelogram stays inside its 3px band vertically, and the
    // few that overhang the window ends are cut by the screen edge anyway.
    let mut mesh = egui::Mesh::default();
    for edge in &[top, bottom, left, right] {
        mesh.add_colored_rect(*edge, dark);
    }
    let mut quad = |a: egui::Pos2, b: egui::Pos2, c: egui::Pos2, d: egui::Pos2| {
        let i = mesh.vertices.len() as u32;
        for p in [a, b, c, d] { mesh.colored_vertex(p, yellow); }
        mesh.add_triangle(i, i + 1, i + 2);
        mesh.add_triangle(i, i + 2, i + 3);
    };
    for edge in &[top, bottom] {
        let h = edge.height();
        let mut x = edge.left() - h - cycle;
        while x < edge.right() + h + cycle {
            quad(egui::pos2(x, edge.bottom()), egui::pos2(x + h, edge.top()),
                 egui::pos2(x + h + sw, edge.top()), egui::pos2(x + sw, edge.bottom()));
            x += cycle;
        }
    }
    for edge in &[left, right] {
        let w = edge.width();
        let mut y = edge.top() - w - cycle;
        while y < edge.bottom() + w + cycle {
            quad(egui::pos2(edge.left(), y + w), egui::pos2(edge.right(), y),
                 egui::pos2(edge.right(), y + sw), egui::pos2(edge.left(), y + w + sw));
            y += cycle;
        }
    }
    painter.add(egui::Shape::mesh(mesh));

    // Corner accents — small yellow squares
    let cs = bw;
    let corner_yellow = egui::Color32::from_rgba_unmultiplied(175, 148, 40, 140);
    for corner in &[
        rect.left_top(),
        egui::pos2(rect.right() - cs, rect.top()),
        egui::pos2(rect.left(), rect.bottom() - cs),
        egui::pos2(rect.right() - cs, rect.bottom() - cs),
    ] {
        painter.rect_filled(
            egui::Rect::from_min_size(*corner, egui::vec2(cs, cs)),
            0.0,
            corner_yellow,
        );
    }

    // Inner edge line for depth
    painter.rect_stroke(
        rect.shrink(bw),
        0.0,
        egui::Stroke::new(1.0_f32, egui::Color32::from_rgba_unmultiplied(50, 42, 18, 100)),
    );
}

// ── Scanline overlay ───────────────────────────────────────────────

/// Paint CRT scanline stripes + edge vignette over the entire window.
///
/// Both are built as a single mesh each (the scanlines were ~200–360 separate
/// `rect_filled` shapes per frame). The old "vignette" loop only ever stacked
/// translucent bands along the *top* edge (a darkened title bar, not a
/// vignette); this is a real edge falloff: a ring of quads whose outer
/// vertices are dark and inner vertices transparent, so the GPU interpolates a
/// smooth gradient on all four sides.
pub fn paint_scanlines(painter: &egui::Painter, rect: egui::Rect) {
    let w = rect.width();

    // Horizontal scanline stripes every 4 pixels
    let scan_color = egui::Color32::from_rgba_premultiplied(0, 0, 0, theme::P_SCAN_ALPHA);
    let mut mesh = egui::Mesh::default();
    let mut y = rect.top();
    while y < rect.bottom() {
        mesh.add_colored_rect(
            egui::Rect::from_min_size(egui::pos2(rect.left(), y + 2.0), egui::vec2(w, 2.0)),
            scan_color);
        y += 4.0;
    }
    painter.add(egui::Shape::mesh(mesh));

    // Edge vignette
    let inset = (rect.width().min(rect.height()) * 0.09).clamp(24.0, 90.0);
    let inner = rect.shrink(inset);
    let dark = egui::Color32::from_rgba_premultiplied(0, 0, 0, 40);
    let clear = egui::Color32::TRANSPARENT;
    let mut v = egui::Mesh::default();
    let o = [rect.left_top(), rect.right_top(), rect.right_bottom(), rect.left_bottom()];
    let n = [inner.left_top(), inner.right_top(), inner.right_bottom(), inner.left_bottom()];
    for p in o { v.colored_vertex(p, dark); }   // 0..4
    for p in n { v.colored_vertex(p, clear); }  // 4..8
    for k in 0..4u32 {
        let k1 = (k + 1) % 4;
        v.add_triangle(k, k1, 4 + k1);
        v.add_triangle(k, 4 + k1, 4 + k);
    }
    painter.add(egui::Shape::mesh(v));
}

// ── The plate: contour field behind the dashboard ─────────────────
//
// The page is the plate: one engraved gold contour field wraps every panel
// (a smooth union of their rounded boxes), lines thicken near what matters
// and under the pointer, and red isobars press in around the posture when
// something needs a look. Drawn by one fragment shader, and only when egui
// repaints — which it does only when something changed (idle costs nothing).

/// Panels drawn this frame (rects, in points), for next frame's plate.
pub fn plate_note_rect(ctx: &egui::Context, r: egui::Rect) {
    ctx.data_mut(|d| d.get_temp_mut_or_default::<Vec<egui::Rect>>(egui::Id::new("plate_rects")).push(r));
}

/// Take the panels noted last frame (call once per frame, before drawing).
pub fn plate_take_rects(ctx: &egui::Context) -> Vec<egui::Rect> {
    ctx.data_mut(|d| std::mem::take(d.get_temp_mut_or_default::<Vec<egui::Rect>>(egui::Id::new("plate_rects"))))
}

struct PlateGl { program: glow::Program, vao: glow::VertexArray }

static PLATE: Mutex<Option<Result<PlateGl, ()>>> = Mutex::new(None);

/// Paint the plate into `rect`: `panels` are the rects the field wraps,
/// `press` = (centre, strength 0..1) of red pressure, `ptr` = the pointer.
pub fn paint_plate(painter: &egui::Painter, rect: egui::Rect, panels: &[egui::Rect],
                   press: Option<(egui::Pos2, f32)>, ptr: Option<egui::Pos2>) {
    const MAX: usize = 24;
    let mut rects = [[0.0_f32; 4]; MAX];
    let n = panels.len().min(MAX);
    for (i, r) in panels.iter().take(MAX).enumerate() {
        rects[i] = [r.center().x - rect.left(), r.center().y - rect.top(), r.width() / 2.0, r.height() / 2.0];
    }
    let press = press.map(|(c, s)| [c.x - rect.left(), c.y - rect.top(), s]).unwrap_or([0.0; 3]);
    let ptr = ptr.filter(|p| rect.contains(*p)).map(|p| [p.x - rect.left(), p.y - rect.top(), 1.0]).unwrap_or([0.0; 3]);
    painter.add(egui::PaintCallback {
        rect,
        callback: Arc::new(eframe::egui_glow::CallbackFn::new(move |info, painter| {
            let gl = painter.gl();
            let mut st = PLATE.lock().unwrap();
            if st.is_none() {
                *st = Some(unsafe { PlateGl::create(gl) }.map_err(|e| log::warn!("plate shader: {}", e)));
            }
            if let Some(Ok(s)) = st.as_ref() {
                unsafe { s.draw(gl, &info, &rects, n, press, ptr) };
            }
        })),
    });
}

impl PlateGl {
    unsafe fn create(gl: &glow::Context) -> Result<Self, String> {
        let ver = eframe::egui_glow::ShaderVersion::get(gl);
        let mut head = ver.version_declaration().to_string();
        if ver == eframe::egui_glow::ShaderVersion::Es100 { head.push_str("#extension GL_OES_standard_derivatives : enable\n"); }
        head.push_str(&format!("#define NEW_SHADER_INTERFACE {}\n", ver.is_new_shader_interface() as i32));
        if ver.is_embedded() { head.push_str("precision highp float;\n"); }
        let program = gl.create_program()?;
        let mut shaders = Vec::new();
        for (kind, src) in [(glow::VERTEX_SHADER, INTRO_VS), (glow::FRAGMENT_SHADER, PLATE_FS)] {
            let sh = gl.create_shader(kind)?;
            gl.shader_source(sh, &format!("{}{}", head, src));
            gl.compile_shader(sh);
            if !gl.get_shader_compile_status(sh) {
                let log = gl.get_shader_info_log(sh);
                gl.delete_shader(sh);
                gl.delete_program(program);
                return Err(log);
            }
            gl.attach_shader(program, sh);
            shaders.push(sh);
        }
        gl.bind_attrib_location(program, 0, "a_pos");
        gl.link_program(program);
        for sh in shaders { gl.detach_shader(program, sh); gl.delete_shader(sh); }
        if !gl.get_program_link_status(program) {
            let log = gl.get_program_info_log(program);
            gl.delete_program(program);
            return Err(log);
        }
        let vao = gl.create_vertex_array()?;
        gl.bind_vertex_array(Some(vao));
        let vbo = gl.create_buffer()?;
        gl.bind_buffer(glow::ARRAY_BUFFER, Some(vbo));
        let tri: [f32; 6] = [-1.0, -1.0, 3.0, -1.0, -1.0, 3.0];
        let bytes: Vec<u8> = tri.iter().flat_map(|f| f.to_le_bytes()).collect();
        gl.buffer_data_u8_slice(glow::ARRAY_BUFFER, &bytes, glow::STATIC_DRAW);
        gl.enable_vertex_attrib_array(0);
        gl.vertex_attrib_pointer_f32(0, 2, glow::FLOAT, false, 8, 0);
        gl.bind_vertex_array(None);
        Ok(Self { program, vao })
    }

    unsafe fn draw(&self, gl: &glow::Context, info: &egui::PaintCallbackInfo, rects: &[[f32; 4]; 24], n: usize,
                   press: [f32; 3], ptr: [f32; 3]) {
        let vp = info.viewport_in_pixels();
        let ppp = info.pixels_per_point;
        gl.use_program(Some(self.program));
        let u = |s: &str| gl.get_uniform_location(self.program, s);
        gl.uniform_2_f32(u("uOrigin").as_ref(), vp.left_px as f32, vp.from_bottom_px as f32);
        gl.uniform_2_f32(u("uRes").as_ref(), vp.width_px as f32, vp.height_px as f32);
        gl.uniform_1_f32(u("uPpp").as_ref(), ppp);
        let flat: Vec<f32> = rects.iter().flat_map(|r| r.iter().copied()).collect();
        gl.uniform_4_f32_slice(u("uRects").as_ref(), &flat);
        gl.uniform_1_i32(u("uN").as_ref(), n as i32);
        gl.uniform_3_f32(u("uPress").as_ref(), press[0], press[1], press[2]);
        gl.uniform_3_f32(u("uPtr").as_ref(), ptr[0], ptr[1], ptr[2]);
        gl.bind_vertex_array(Some(self.vao));
        gl.draw_arrays(glow::TRIANGLES, 0, 3);
        gl.bind_vertex_array(None);
    }
}

const PLATE_FS: &str = r#"
#if NEW_SHADER_INTERFACE
out vec4 out_color;
#else
#define out_color gl_FragColor
#endif
uniform vec2 uOrigin; uniform vec2 uRes; uniform float uPpp;
uniform vec4 uRects[24]; uniform int uN; uniform vec3 uPress; uniform vec3 uPtr;
float hash(vec2 p){p=fract(p*vec2(123.34,456.21));p+=dot(p,p+45.32);return fract(p.x*p.y);}
float noise(vec2 p){vec2 i=floor(p),f=fract(p);vec2 u=f*f*(3.0-2.0*f);return mix(mix(hash(i),hash(i+vec2(1.0,0.0)),u.x),mix(hash(i+vec2(0.0,1.0)),hash(i+vec2(1.0,1.0)),u.x),u.y);}
float hatch(float f,float lum,float h,float g){float tri=abs(fract(f/h+0.5)-0.5)*2.0;return clamp((lum-tri)*h*0.5/g+0.5,0.0,1.0)*min(1.0,lum*h/g);}
float sdRB(vec2 p,vec2 c,vec2 b,float r){vec2 q=abs(p-c)-b+r;return length(max(q,0.0))+min(max(q.x,q.y),0.0)-r;}
float smin(float a,float b,float k){float h=clamp(0.5+0.5*(b-a)/k,0.0,1.0);return mix(b,a,h)-k*h*(1.0-h);}
void main(){
 // Points, top-down, inside the plate.
 vec2 p=(gl_FragCoord.xy-uOrigin)/uPpp; p.y=uRes.y/uPpp-p.y;
 float F=4000.0;
 for(int i=0;i<24;i++){ if(i>=uN) break; vec4 r=uRects[i]; F=smin(F,sdRB(p,r.xy,r.zw,4.0),14.0); }
 float n=noise(p/140.0)*0.6+noise(p/47.0)*0.25-0.42;
 float f=F+n*9.0;
 float g=max(fwidth(f),1e-3);
 // A clear margin round every panel: the lines begin past it.
 // Kept faint (eye-strain pass): the contours are a texture behind the
 // panels, never something that competes with the text on them.
 float lum=(0.02+0.07*exp(-max(F-22.0,0.0)/90.0))*smoothstep(14.0,26.0,F);
 vec2 d=p-uPtr.xy; lum+=uPtr.z*0.08*exp(-dot(d,d)/(150.0*150.0))*smoothstep(14.0,26.0,F);
 vec3 gold=vec3(0.776,0.675,0.376);
 // theme::COLOR_BG (11, 10, 8)
 vec3 col=vec3(0.0431,0.0392,0.0314);
 col+=hatch(f,clamp(lum,0.0,0.5),15.0,g)*gold*(0.20+0.30*clamp(lum*3.0,0.0,1.0));
 // Pressure: red isobars round the posture when something needs a look.
 vec2 e=p-uPress.xy; float P=uPress.z*exp(-dot(e,e)/(320.0*320.0));
 float fr=P*14.0; float lr=clamp(P*0.6,0.0,0.45)*smoothstep(14.0,26.0,F);
 col+=hatch(fr,lr,1.0,max(fwidth(fr),1e-4))*vec3(1.0,0.3,0.27)*(0.4+0.6*lr);
 out_color=vec4(clamp(col,0.0,1.0),1.0);
}
"#;

// ── Phosphor title bar ─────────────────────────────────────────────

pub struct PhosphorTitleBar {
    dragging:       bool,
    finger_texture: Option<egui::TextureHandle>,
}

impl PhosphorTitleBar {
    pub fn new() -> Self {
        Self { dragging: false, finger_texture: None }
    }

    /// The whole bar moves the window (drag) and maximizes it (double-click).
    /// Call first: widgets added after it sit on top and take their own clicks.
    pub fn drag_surface(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, rect: egui::Rect) {
        let resp = ui.interact(rect, egui::Id::new("title_drag"), egui::Sense::click_and_drag());
        if resp.drag_started() { self.dragging = true; }
        if resp.dragged() && self.dragging && resp.drag_delta().length_sq() > 0.0 {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }
        if resp.drag_stopped() { self.dragging = false; }
        if resp.double_clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(
                !ctx.input(|i| i.viewport().maximized.unwrap_or(false))));
        }
    }

    /// The mascot's texture, once the title bar has drawn it (board G's first run).
    pub fn mascot(&self) -> Option<egui::TextureId> { self.finger_texture.as_ref().map(|t| t.id()) }

    /// The mascot and the wordmark, left of the view tabs.
    pub fn brand(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) -> egui::Response {
        if self.finger_texture.is_none() {
            self.finger_texture = Some(load_png_texture_defringe(ctx, "titlebar_finger", FINGER_PNG));
        }
        let word = theme::spaced(ui.painter(), "THOUGHTSLAYER", theme::display(22.0), theme::COLOR_GOLD_BRIGHT, 22.0 * 0.02);
        let size = egui::vec2(23.0 + 8.0 + word.size().x, theme::TITLE_BAR_HEIGHT);
        let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
        let p = ui.painter();
        if let Some(tex) = &self.finger_texture {
            // The hand at 18 × 27 (the art is 2:3, so it fills the box).
            let img = egui::Rect::from_min_size(egui::pos2(rect.left() + 2.0, rect.center().y - 13.5), egui::vec2(18.0, 27.0));
            p.image(tex.id(), img, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE);
        }
        let wp = egui::pos2(rect.left() + 31.0, rect.center().y - word.size().y / 2.0);
        theme::paint_wordmark(p, wp, 22.0, "THOUGHTSLAYER");
        resp.on_hover_text(concat!("ThoughtSlayer v", env!("CARGO_PKG_VERSION"), " \u{2014} network sentinel. Nothing it sees leaves this computer."))
    }

    /// Minimize, maximize and close, 46 × 48 each, flush right. Call inside a
    /// right-to-left layout (close is added first so it lands rightmost).
    pub fn window_buttons(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let h = theme::TITLE_BAR_HEIGHT;
        let btn = |ui: &mut egui::Ui, close: bool| {
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(46.0, h), egui::Sense::click());
            let hov = resp.hovered();
            if hov {
                ui.painter().rect_filled(rect, 0.0,
                    if close { egui::Color32::from_rgb(200, 50, 42) } else { theme::P_PHOSPHOR.gamma_multiply(0.08) });
            }
            let col = if close && hov { egui::Color32::WHITE } else if hov { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT_2 };
            (rect, resp, col)
        };
        let s = |c: egui::Color32| egui::Stroke::new(1.2_f32, c);

        let (r, resp, col) = btn(ui, true);
        let c = r.center();
        ui.painter().line_segment([c + egui::vec2(-4.5, -4.5), c + egui::vec2(4.5, 4.5)], s(col));
        ui.painter().line_segment([c + egui::vec2(4.5, -4.5), c + egui::vec2(-4.5, 4.5)], s(col));
        if resp.clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
        resp.on_hover_text("Close \u{2014} you choose: keep watching from the tray, or quit");

        let (r, resp, col) = btn(ui, false);
        ui.painter().rect_stroke(egui::Rect::from_center_size(r.center(), egui::vec2(9.0, 9.0)), 0.0, s(col));
        if resp.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(
                !ctx.input(|i| i.viewport().maximized.unwrap_or(false))));
        }
        resp.on_hover_text("Maximize / restore");

        let (r, resp, col) = btn(ui, false);
        ui.painter().hline(r.center().x - 5.0..=r.center().x + 5.0, r.center().y, s(col));
        if resp.clicked() { ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true)); }
        resp.on_hover_text("Minimize");
    }
}

