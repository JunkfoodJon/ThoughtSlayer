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

// ── Boot sequence ──────────────────────────────────────────────────

const CHAR_DELAY: f64 = 0.018;   // seconds per character
const LINE_PAUSE: f64 = 0.200;   // seconds between lines
const FADE_DURATION: f64 = 0.5;  // seconds for fade-out

/// Stats collected from loaded state passed into the boot animation.
pub struct BootStats {
    pub friend_count:       usize,
    pub foe_count:          usize,
    pub blocklist_entries:  usize,
    pub blocklist_lists:    usize,
    pub db_record_count:    usize,
}

fn build_boot_lines(stats: &BootStats) -> Vec<String> {
    let blocklist_line = format!(
        "Threat intel: {:>5} entries / {:>2} lists. [OK]",
        stats.blocklist_entries, stats.blocklist_lists
    );
    let ff_line = format!(
        "Friends: {:>3}  |  Foes: {:>3}............. [OK]",
        stats.friend_count, stats.foe_count
    );
    let db_line = if stats.db_record_count > 0 {
        Some(format!(
            "Loaded session history: {:>5} records ...... [OK]",
            stats.db_record_count
        ))
    } else {
        Some("Loaded session history:     0 records ...... [OK]".to_string())
    };
    let mut lines = vec![
        format!("THOUGHTSLAYER OS v{}", env!("CARGO_PKG_VERSION")),
        "Copyright (c) 2026 JunkfoodJon \u{2014} MIT License".into(),
        "".into(),
        "Initializing kernel modules............ [OK]".into(),
        "Loading geolocation database........... [OK]".into(),
        blocklist_line,
        "Starting connection poll engine........ [OK]".into(),
        ff_line,
        "Binding raw socket interface........... [OK]".into(),
    ];
    if let Some(l) = db_line { lines.push(l); }
    lines.push("".into());
    lines.push(">>> SYSTEM READY \u{2014} MONITORING ACTIVE <<<".into());
    lines
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum BootPhase {
    Typing,
    Pausing,
    Fading,
    SpiralWipe,
    Done,
}

const SPIRAL_DURATION: f64 = 0.9; // seconds for the spiral-out wipe

pub struct BootAnimation {
    boot_lines:      Vec<String>,
    displayed_lines: Vec<String>,
    current_line:    String,
    line_idx:        usize,
    char_idx:        usize,
    phase:           BootPhase,
    last_tick:       f64,
    fade_alpha:      f32,
    pause_until:     f64,
    finger_texture:  Option<egui::TextureHandle>,
}

impl BootAnimation {
    pub fn new(stats: BootStats) -> Self {
        Self {
            boot_lines:      build_boot_lines(&stats),
            displayed_lines: Vec::new(),
            current_line:    String::new(),
            line_idx:        0,
            char_idx:        0,
            phase:           BootPhase::Typing,
            last_tick:       0.0,
            fade_alpha:      1.0,
            pause_until:     0.0,
            finger_texture:  None,
        }
    }

    pub fn is_done(&self) -> bool {
        self.phase == BootPhase::Done
    }

    /// Returns true when the spiral wipe is actively revealing the main UI.
    pub fn is_spiral_wipe(&self) -> bool {
        self.phase == BootPhase::SpiralWipe
    }

    /// The monotonic time when the spiral wipe started.
    pub fn spiral_start_time(&self) -> f64 {
        self.last_tick
    }

    /// Force the boot animation to Done (called once the spiral finishes).
    pub fn force_done(&mut self) {
        self.phase = BootPhase::Done;
    }

    /// Advance the animation and render. Returns true while still running.
    pub fn show(&mut self, ctx: &egui::Context, ui: &mut egui::Ui) -> bool {
        if self.phase == BootPhase::Done {
            return false;
        }

        let now = ctx.input(|i| i.time);
        if self.last_tick == 0.0 { self.last_tick = now; }

        // State machine
        match self.phase {
            BootPhase::Typing => {
                if now - self.last_tick >= CHAR_DELAY {
                    self.last_tick = now;
                    if self.line_idx >= self.boot_lines.len() {
                        self.phase = BootPhase::Pausing;
                        self.pause_until = now + 0.6;
                    } else {
                        let line = &self.boot_lines[self.line_idx];
                        if self.char_idx < line.len() {
                            // Handle UTF-8 char boundaries
                            if let Some(ch) = line[self.char_idx..].chars().next() {
                                self.current_line.push(ch);
                                self.char_idx += ch.len_utf8();
                            }
                        } else {
                            self.displayed_lines.push(self.current_line.clone());
                            self.current_line.clear();
                            self.char_idx = 0;
                            self.line_idx += 1;
                            // Blank lines get no pause, others get LINE_PAUSE
                            if !line.is_empty() {
                                self.phase = BootPhase::Pausing;
                                self.pause_until = now + LINE_PAUSE;
                            }
                        }
                    }
                }
            }
            BootPhase::Pausing => {
                if now >= self.pause_until {
                    if self.line_idx >= self.boot_lines.len() {
                        self.phase = BootPhase::Fading;
                        self.last_tick = now;
                    } else {
                        self.phase = BootPhase::Typing;
                    }
                }
            }
            BootPhase::Fading => {
                let elapsed = now - self.last_tick;
                self.fade_alpha = (1.0 - (elapsed / FADE_DURATION) as f32).max(0.0);
                if self.fade_alpha <= 0.0 {
                    self.phase = BootPhase::SpiralWipe;
                    self.last_tick = now;
                    self.fade_alpha = 0.0;
                }
            }
            BootPhase::SpiralWipe => {
                let elapsed = now - self.last_tick;
                if elapsed >= SPIRAL_DURATION {
                    self.phase = BootPhase::Done;
                    return false;
                }
                // Progress 0..1 — how much of the spiral has been revealed
                let t = (elapsed / SPIRAL_DURATION) as f32;
                let rect = ui.available_rect_before_wrap();
                Self::paint_spiral_wipe(ui, rect, t);
                ctx.request_repaint();
                return true;
            }
            BootPhase::Done => return false,
        }

        // Render
        let rect = ui.available_rect_before_wrap();
        let alpha = (self.fade_alpha * 255.0) as u8;

        // Black background
        ui.painter().rect_filled(rect, 0.0, egui::Color32::from_rgba_premultiplied(0, 0, 0, alpha));

        // Enable window dragging during boot animation
        let drag_resp = ui.interact(rect, egui::Id::new("boot_drag"), egui::Sense::drag());
        if drag_resp.dragged() {
            ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
        }

        // ── Middle finger background image (PNG, centred, ghosted) ─────────
        {
            // Lazy-load once
            if self.finger_texture.is_none() {
                self.finger_texture = Some(load_png_texture_defringe(ctx, "boot_finger", FINGER_PNG));
            }
            if let Some(tex) = &self.finger_texture {
                let [tex_w, tex_h] = tex.size();
                let aspect = tex_w as f32 / tex_h as f32;
                // Scale to 68% of window height, keep aspect ratio
                let img_h = rect.height() * 0.68;
                let img_w = img_h * aspect;
                let img_x = rect.left() + (rect.width() - img_w) / 2.0;
                let img_y = rect.top() + (rect.height() - img_h) / 2.0;
                let img_rect = egui::Rect::from_min_size(
                    egui::pos2(img_x, img_y),
                    egui::vec2(img_w, img_h),
                );
                let tint_alpha = (self.fade_alpha * 0.38 * 255.0) as u8;
                let tint = egui::Color32::from_rgba_unmultiplied(255, 255, 255, tint_alpha);
                ui.painter().image(
                    tex.id(),
                    img_rect,
                    egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    tint,
                );

                // ── Gradient dissolution at bottom — 32 strips, quadratic ramp ──
                // Starts transparent at 65% image height, fully black at the bottom.
                const FADE_STRIPS: usize = 32;
                const FADE_START: f32 = 0.65; // fraction of image height where fade begins
                let fade_start_y = img_rect.min.y + img_rect.height() * FADE_START;
                let fade_end_y   = img_rect.max.y;
                let fade_span    = (fade_end_y - fade_start_y).max(1.0);
                let strip_h      = fade_span / FADE_STRIPS as f32 + 1.0; // +1 px overlap
                for i in 0..FADE_STRIPS {
                    let t = i as f32 / FADE_STRIPS as f32;
                    let strip_y = fade_start_y + fade_span * t;
                    // Quadratic ramp × global fade_alpha so it respects the fade-out
                    let raw_alpha = t * t * self.fade_alpha;
                    let a = (raw_alpha * 255.0) as u8;
                    if a == 0 { continue; }
                    ui.painter().rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(img_rect.min.x, strip_y),
                            egui::pos2(img_rect.max.x, strip_y + strip_h),
                        ),
                        0.0,
                        egui::Color32::from_rgba_unmultiplied(0, 0, 0, a),
                    );
                }
            }
        }

        // Left-aligned boot text, vertically centred
        let line_h = 18.0;
        let total_lines = self.boot_lines.len() as f32;
        let block_height = total_lines * line_h;
        let x_margin = 70.0_f32;
        let y_start = ((rect.height() - block_height) / 2.0).max(40.0);

        // Displayed lines
        for (i, line) in self.displayed_lines.iter().enumerate() {
            let y = rect.top() + y_start + i as f32 * line_h;
            let pos = egui::pos2(rect.left() + x_margin, y);

            if line.contains("[OK]") {
                if let Some(ok_idx) = line.find("[OK]") {
                    let before = &line[..ok_idx];
                    let before_color = egui::Color32::from_rgba_premultiplied(160, 160, 160, alpha);
                    let ok_color = egui::Color32::from_rgba_premultiplied(200, 180, 80, alpha);
                    ui.painter().text(
                        pos,
                        egui::Align2::LEFT_TOP,
                        before,
                        egui::FontId::monospace(11.0),
                        before_color,
                    );
                    let before_width = ui.painter().layout_no_wrap(
                        before.to_string(), egui::FontId::monospace(11.0), before_color
                    ).rect.width();
                    ui.painter().text(
                        egui::pos2(pos.x + before_width, y),
                        egui::Align2::LEFT_TOP,
                        "[OK]",
                        egui::FontId::monospace(11.0),
                        ok_color,
                    );
                }
            } else if line.starts_with(">>>") {
                let color = egui::Color32::from_rgba_premultiplied(240, 210, 100, alpha);
                ui.painter().text(pos, egui::Align2::LEFT_TOP, line, egui::FontId::monospace(11.0), color);
            } else if line.starts_with("THOUGHTSLAYER") {
                let color = egui::Color32::from_rgba_premultiplied(220, 195, 80, alpha);
                ui.painter().text(pos, egui::Align2::LEFT_TOP, line, egui::FontId::monospace(16.0), color);
            } else {
                let color = egui::Color32::from_rgba_premultiplied(120, 120, 120, alpha);
                ui.painter().text(pos, egui::Align2::LEFT_TOP, line, egui::FontId::monospace(11.0), color);
            }
        }

        // Current typing line with blinking cursor
        if self.phase == BootPhase::Typing || self.phase == BootPhase::Pausing {
            let i = self.displayed_lines.len();
            let y = rect.top() + y_start + i as f32 * line_h;
            let pos = egui::pos2(rect.left() + x_margin, y);
            let cursor = if (now * 4.0) as u64 % 2 == 0 { "_" } else { " " };
            let text = format!("{}{}", self.current_line, cursor);
            let color = egui::Color32::from_rgba_premultiplied(180, 180, 180, alpha);
            ui.painter().text(pos, egui::Align2::LEFT_TOP, text, egui::FontId::monospace(11.0), color);
        }

        ctx.request_repaint();
        true
    }

    /// Paint a Pokémon-style spiral wipe from centre outward.
    ///
    /// A rectangular spiral path starts at the screen centre and expands
    /// outward in concentric rectangular loops. The wipe reveals (clears
    /// to transparent) along that path as `t` goes from 0 → 1, creating
    /// the classic RPG battle-transition look.
    fn paint_spiral_wipe(ui: &egui::Ui, rect: egui::Rect, t: f32) {
        Self::paint_spiral_wipe_painter(ui.painter(), rect, t);
    }

    /// Pokémon-style rectangular spiral wipe from centre outward.
    /// Black covers unrevealed areas; revealed areas are transparent.
    pub fn paint_spiral_wipe_painter(painter: &egui::Painter, rect: egui::Rect, t: f32) {
        // Ease-out-quad for a snappy feel
        let t = 1.0 - (1.0 - t) * (1.0 - t);

        let cx = rect.center().x;
        let cy = rect.center().y;
        let half_w = rect.width() * 0.5;
        let half_h = rect.height() * 0.5;

        // How many rectangular spiral rings from centre to edge
        let ring_thickness = 28.0_f32;
        let max_rings = ((half_w.max(half_h)) / ring_thickness).ceil() as usize + 2;

        // Total segments: 4 sides × max_rings
        let total_segs = (max_rings * 4) as f32;
        let revealed = t * total_segs;

        // Draw black over unrevealed areas via concentric rectangular strips.
        // Each ring is one rectangular loop; within each ring, the 4 sides
        // wipe in order: right → bottom → left → top.
        for ring in 0..max_rings {
            let r = ring as f32;
            let seg_base = (ring * 4) as f32;

            // How far we are within this ring (0..4, fractional)
            let ring_progress = (revealed - seg_base).clamp(0.0, 4.0);

            // If this ring is fully revealed, skip drawing it
            if ring_progress >= 4.0 {
                continue;
            }

            // Outer edge of this ring
            let out_x = (r + 1.0) * ring_thickness;
            let out_y = (r + 1.0) * ring_thickness;
            // Inner edge (centre of first ring is 0)
            let in_x = r * ring_thickness;
            let in_y = r * ring_thickness;

            let black = egui::Color32::BLACK;

            // Right side strip
            if ring_progress < 1.0 {
                let frac = ring_progress;
                // Partially revealed from top to bottom
                let strip_top = cy - out_y;
                let strip_bot = cy + out_y;
                let reveal_y = strip_top + (strip_bot - strip_top) * frac;
                // Un-revealed portion
                if reveal_y < strip_bot {
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(cx + in_x, reveal_y),
                            egui::pos2(cx + out_x, strip_bot),
                        ),
                        0.0, black,
                    );
                }
                // All subsequent sides are fully black
                // Bottom
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - out_x, cy + in_y),
                        egui::pos2(cx + in_x, cy + out_y),
                    ),
                    0.0, black,
                );
                // Left
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - out_x, cy - out_y),
                        egui::pos2(cx - in_x, cy + out_y),
                    ),
                    0.0, black,
                );
                // Top
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - out_x, cy - out_y),
                        egui::pos2(cx + out_x, cy - in_y),
                    ),
                    0.0, black,
                );
            } else if ring_progress < 2.0 {
                let frac = ring_progress - 1.0;
                // Bottom side: wipe from right to left
                let strip_right = cx + in_x;
                let strip_left = cx - out_x;
                let reveal_x = strip_right + (strip_left - strip_right) * frac;
                if reveal_x > strip_left {
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(strip_left, cy + in_y),
                            egui::pos2(reveal_x, cy + out_y),
                        ),
                        0.0, black,
                    );
                }
                // Left still fully black
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - out_x, cy - out_y),
                        egui::pos2(cx - in_x, cy + in_y),
                    ),
                    0.0, black,
                );
                // Top still fully black
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - in_x, cy - out_y),
                        egui::pos2(cx + out_x, cy - in_y),
                    ),
                    0.0, black,
                );
            } else if ring_progress < 3.0 {
                let frac = ring_progress - 2.0;
                // Left side: wipe from bottom to top
                let strip_bot = cy + in_y;
                let strip_top = cy - out_y;
                let reveal_y = strip_bot + (strip_top - strip_bot) * frac;
                if reveal_y > strip_top {
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(cx - out_x, strip_top),
                            egui::pos2(cx - in_x, reveal_y),
                        ),
                        0.0, black,
                    );
                }
                // Top still fully black
                painter.rect_filled(
                    egui::Rect::from_min_max(
                        egui::pos2(cx - in_x, cy - out_y),
                        egui::pos2(cx + out_x, cy - in_y),
                    ),
                    0.0, black,
                );
            } else {
                let frac = ring_progress - 3.0;
                // Top side: wipe from left to right
                let strip_left = cx - in_x;
                let strip_right = cx + out_x;
                let reveal_x = strip_left + (strip_right - strip_left) * frac;
                if reveal_x < strip_right {
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(reveal_x, cy - out_y),
                            egui::pos2(strip_right, cy - in_y),
                        ),
                        0.0, black,
                    );
                }
            }
        }

        // Fill corners/edges beyond the spiral extent with black
        let max_extent = (max_rings as f32 + 1.0) * ring_thickness;
        // Right edge
        if cx + max_extent < rect.right() {
            painter.rect_filled(
                egui::Rect::from_min_max(
                    egui::pos2(cx + max_extent, rect.top()),
                    rect.right_bottom(),
                ),
                0.0, egui::Color32::BLACK,
            );
        }
        // Left edge
        if cx - max_extent > rect.left() {
            painter.rect_filled(
                egui::Rect::from_min_max(
                    rect.left_top(),
                    egui::pos2(cx - max_extent, rect.bottom()),
                ),
                0.0, egui::Color32::BLACK,
            );
        }
    }
}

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
    let dark = egui::Color32::from_rgba_premultiplied(0, 0, 0, 70);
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

// ── Phosphor title bar ─────────────────────────────────────────────

pub struct PhosphorTitleBar {
    glow_phase:     f64,
    bar_values:     [f32; 5],
    bar_targets:    [f32; 5],
    dragging:       bool,
    finger_texture: Option<egui::TextureHandle>,
    /// Last input (egui time): the title glow breathes only while you're at
    /// the window, and holds still when you're not — no frames spent on it.
    last_active:    f64,
}

/// How long after the last input the title glow keeps breathing.
const BREATHE_SECS: f64 = 8.0;

impl PhosphorTitleBar {
    pub fn new() -> Self {
        Self {
            glow_phase:     0.0,
            bar_values:     [0.3, 0.5, 0.7, 0.4, 0.6],
            bar_targets:    [0.3, 0.5, 0.7, 0.4, 0.6],
            dragging:       false,
            finger_texture: None,
            last_active:    f64::NEG_INFINITY,
        }
    }

    /// Drive the title-bar SIG bars from real activity (the app feeds the
    /// status-bar SignalMeter's newest samples). Previously never called, so
    /// the bars were random jitter around fixed targets despite a tooltip
    /// claiming "real-time network activity".
    pub fn set_signal(&mut self, values: &[f32]) {
        for (i, &v) in values.iter().take(5).enumerate() {
            self.bar_targets[i] = v;
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        // "You're at the window" = a real input event this frame.
        let (time, active) = ctx.input(|i| (i.time, i.pointer.any_down() || i.events.iter().any(|e| matches!(e,
            egui::Event::PointerMoved(_) | egui::Event::PointerButton { .. } | egui::Event::MouseWheel { .. }
            | egui::Event::Key { .. } | egui::Event::Text(_)))));
        if active { self.last_active = time; }
        let breathing = time - self.last_active < BREATHE_SECS;
        if breathing { self.glow_phase = (time * 1.6) % (2.0 * std::f64::consts::PI); }

        // Ease the bars toward the real samples (no jitter: motion here means
        // the activity changed, nothing else).
        let mut easing = false;
        for i in 0..5 {
            let target = self.bar_targets[i].clamp(0.05, 1.0);
            let diff = target - self.bar_values[i];
            if diff.abs() > 0.004 {
                self.bar_values[i] += diff * 0.35;
                easing = true;
            } else {
                self.bar_values[i] = target;
            }
        }

        let (rect, resp) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), theme::TITLE_BAR_HEIGHT),
            egui::Sense::click_and_drag(),
        );

        // ── Window dragging ────────────────────────────────────────
        // Exclude the button zone (right 100px) from drag handling
        let button_zone_left = rect.right() - 100.0;
        let pointer_pos = ctx.input(|i| i.pointer.hover_pos());
        let in_button_zone = pointer_pos
            .map(|p| p.x >= button_zone_left && rect.contains(p))
            .unwrap_or(false);

        if !in_button_zone {
            if resp.drag_started() {
                self.dragging = true;
            }
            if resp.dragged() && self.dragging {
                let delta = resp.drag_delta();
                if delta.length_sq() > 0.0 {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }
            }
        }
        if resp.drag_stopped() {
            self.dragging = false;
        }

        // Double-click to maximize/restore
        if resp.double_clicked() && !in_button_zone {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(
                !ctx.input(|i| i.viewport().maximized.unwrap_or(false))
            ));
        }

        let painter = ui.painter_at(rect);

        // Background
        painter.rect_filled(rect, 0.0, egui::Color32::from_rgb(12, 12, 12));

        // Top phosphor line
        painter.line_segment(
            [rect.left_top(), rect.right_top()],
            egui::Stroke::new(1.0_f32, theme::P_PHOSPHOR),
        );

        // Bottom border
        let bottom_y = rect.bottom() - 1.0;
        painter.line_segment(
            [egui::pos2(rect.left(), bottom_y), egui::pos2(rect.right(), bottom_y)],
            egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(50, 42, 18)),
        );

        // Glow intensity — keep the core bright, reduce only the glow layers
        let glow_t = (0.85 + 0.15 * self.glow_phase.sin() as f32).clamp(0.0, 1.0);

        // Title text — large, bold metallic gold (hazard industrial theme)
        let title = "THOUGHTSLAYER";
        let tx = rect.left() + 16.0;
        let ty = rect.center().y - 4.0;
        let title_size = 22.0;

        // Outer glow (warm amber halo)
        let glow_a = (45.0 * glow_t) as u8;
        let glow_color = egui::Color32::from_rgba_unmultiplied(195, 165, 45, glow_a);
        for &(dx, dy) in &[(-2.0, 0.0), (2.0, 0.0), (0.0, -2.0), (0.0, 2.0)] {
            painter.text(
                egui::pos2(tx + dx, ty + dy),
                egui::Align2::LEFT_CENTER,
                title,
                egui::FontId::monospace(title_size),
                glow_color,
            );
        }

        // Inner glow — tighter golden outline
        let inner_a = (100.0 * glow_t) as u8;
        let inner_color = egui::Color32::from_rgba_unmultiplied(220, 195, 70, inner_a);
        for &(dx, dy) in &[(-1.0, 0.0), (1.0, 0.0), (0.0, -1.0), (0.0, 1.0)] {
            painter.text(egui::pos2(tx + dx, ty + dy), egui::Align2::LEFT_CENTER, title,
                egui::FontId::monospace(title_size), inner_color);
        }

        // Core text — full brightness gold, always crisp
        let core_color = egui::Color32::from_rgb(240, 215, 100);
        painter.text(egui::pos2(tx, ty), egui::Align2::LEFT_CENTER, title, egui::FontId::monospace(title_size), core_color);

        // Sub-label
        painter.text(
            egui::pos2(tx + 2.0, ty + 18.0),
            egui::Align2::LEFT_CENTER,
            concat!("NETWORK SENTINEL v", env!("CARGO_PKG_VERSION")),
            egui::FontId::monospace(8.0),
            egui::Color32::from_rgb(120, 100, 45),
        );

        // ── Middle-finger icon to the right of the title ───────────
        {
            // Lazy-load — reuse same texture as boot screen
            if self.finger_texture.is_none() {
                self.finger_texture = Some(load_png_texture_defringe(ctx, "titlebar_finger", FINGER_PNG));
            }
            if let Some(tex) = &self.finger_texture {
                let [tex_w, tex_h] = tex.size();
                let aspect = tex_w as f32 / tex_h as f32;
                // Make it tall enough to fill most of the title bar height
                let icon_h = theme::TITLE_BAR_HEIGHT - 8.0;
                let icon_w = icon_h * aspect;
                // Compute text block width to position icon just after it
                let title_text_w = painter.layout_no_wrap(
                    title.to_string(),
                    egui::FontId::monospace(title_size),
                    core_color,
                ).rect.width();
                let icon_x = tx + title_text_w + 10.0;
                let icon_y = rect.top() + (theme::TITLE_BAR_HEIGHT - icon_h) / 2.0;
                let icon_rect = egui::Rect::from_min_size(
                    egui::pos2(icon_x, icon_y),
                    egui::vec2(icon_w, icon_h),
                );
                let tint = egui::Color32::from_rgba_unmultiplied(255, 255, 255, 220);
                painter.image(
                    tex.id(),
                    icon_rect,
                    egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                    tint,
                );

                // Gradient dissolution — fade icon into bar background at the bottom.
                // Bar background is rgb(12,12,12); we ramp to full opacity of that color.
                const TB_FADE_STRIPS: usize = 16;
                const TB_FADE_START:  f32   = 0.45; // fraction of icon height where fade begins
                let tb_fade_start_y = icon_rect.min.y + icon_rect.height() * TB_FADE_START;
                let tb_fade_span    = (icon_rect.max.y - tb_fade_start_y).max(1.0);
                let tb_strip_h      = tb_fade_span / TB_FADE_STRIPS as f32 + 1.0;
                for i in 0..TB_FADE_STRIPS {
                    let t   = i as f32 / TB_FADE_STRIPS as f32;
                    let sy  = tb_fade_start_y + tb_fade_span * t;
                    let a   = (t * t * 255.0) as u8;
                    if a == 0 { continue; }
                    painter.rect_filled(
                        egui::Rect::from_min_max(
                            egui::pos2(icon_rect.min.x, sy),
                            egui::pos2(icon_rect.max.x, sy + tb_strip_h),
                        ),
                        0.0,
                        egui::Color32::from_rgba_unmultiplied(12, 12, 12, a),
                    );
                }
            }
        }

        // ── Window control buttons (right side) ────────────────────
        let btn_w = 36.0_f32;
        let btn_h = 26.0_f32;
        let btn_y = rect.top() + (theme::TITLE_BAR_HEIGHT - btn_h) / 2.0;
        let btn_gap = 2.0_f32;
        let btn_border = egui::Color32::from_rgb(55, 50, 35);

        // Minimize button
        let min_rect = egui::Rect::from_min_size(
            egui::pos2(rect.right() - 3.0 * (btn_w + btn_gap) - 4.0, btn_y),
            egui::vec2(btn_w, btn_h),
        );
        let min_resp = ui.allocate_rect(min_rect, egui::Sense::click());
        let min_hovered = min_resp.hovered();
        painter.rect_filled(min_rect, 3.0,
            if min_hovered { egui::Color32::from_rgb(45, 40, 25) }
            else { egui::Color32::from_rgb(18, 18, 18) });
        painter.rect_stroke(min_rect, 3.0, egui::Stroke::new(1.0_f32, btn_border));
        painter.line_segment(
            [egui::pos2(min_rect.center().x - 6.0, min_rect.center().y),
             egui::pos2(min_rect.center().x + 6.0, min_rect.center().y)],
            egui::Stroke::new(1.5_f32, if min_hovered { theme::COLOR_TEXT } else { theme::COLOR_TEXT_DIM }),
        );
        if min_resp.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        min_resp.on_hover_text("Minimize window");

        // Maximize button
        let max_rect = egui::Rect::from_min_size(
            egui::pos2(rect.right() - 2.0 * (btn_w + btn_gap) - 4.0, btn_y),
            egui::vec2(btn_w, btn_h),
        );
        let max_resp = ui.allocate_rect(max_rect, egui::Sense::click());
        let max_hovered = max_resp.hovered();
        painter.rect_filled(max_rect, 3.0,
            if max_hovered { egui::Color32::from_rgb(45, 40, 25) }
            else { egui::Color32::from_rgb(18, 18, 18) });
        painter.rect_stroke(max_rect, 3.0, egui::Stroke::new(1.0_f32, btn_border));
        painter.rect_stroke(
            max_rect.shrink(8.0), 1.0,
            egui::Stroke::new(1.2_f32, if max_hovered { theme::COLOR_TEXT } else { theme::COLOR_TEXT_DIM }),
        );
        if max_resp.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Maximized(
                !ctx.input(|i| i.viewport().maximized.unwrap_or(false))
            ));
        }
        max_resp.on_hover_text("Maximize / Restore window");

        // Close button
        let close_rect = egui::Rect::from_min_size(
            egui::pos2(rect.right() - 1.0 * (btn_w + btn_gap) - 4.0, btn_y),
            egui::vec2(btn_w, btn_h),
        );
        let close_resp = ui.allocate_rect(close_rect, egui::Sense::click());
        let close_hovered = close_resp.hovered();
        painter.rect_filled(close_rect, 3.0,
            if close_hovered { egui::Color32::from_rgb(140, 35, 35) }
            else { egui::Color32::from_rgb(18, 18, 18) });
        painter.rect_stroke(close_rect, 3.0,
            egui::Stroke::new(1.0_f32, if close_hovered { egui::Color32::from_rgb(180, 60, 60) } else { btn_border }));
        let cx = close_rect.center();
        let d = 5.0_f32;
        painter.line_segment(
            [egui::pos2(cx.x - d, cx.y - d), egui::pos2(cx.x + d, cx.y + d)],
            egui::Stroke::new(1.5_f32, if close_hovered { egui::Color32::WHITE } else { theme::COLOR_FOE }),
        );
        painter.line_segment(
            [egui::pos2(cx.x + d, cx.y - d), egui::pos2(cx.x - d, cx.y + d)],
            egui::Stroke::new(1.5_f32, if close_hovered { egui::Color32::WHITE } else { theme::COLOR_FOE }),
        );
        if close_resp.clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        close_resp.on_hover_text("Close ThoughtSlayer");

        // ── Signal bars ────────────────────────────────────────────
        let bar_w_s = 6.0_f32;
        let bar_gap_s = 4.0_f32;
        let bar_max_h = rect.height() - 14.0;
        // Position bars left of the window control buttons
        let bar_x_start = rect.right() - 3.0 * (btn_w + btn_gap) - (bar_w_s + bar_gap_s) * 5.0 - 24.0;
        let bar_y_base = rect.bottom() - 7.0;

        for (i, &val) in self.bar_values.iter().enumerate() {
            let bx = bar_x_start + i as f32 * (bar_w_s + bar_gap_s);
            let bh = (val * bar_max_h).max(3.0);
            let by = bar_y_base - bh;

            // Track background
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(bx, bar_y_base - bar_max_h), egui::vec2(bar_w_s, bar_max_h)),
                0.0,
                egui::Color32::from_rgb(25, 25, 25),
            );

            // Lit portion
            let color = if val > 0.75 {
                egui::Color32::from_rgba_premultiplied(255, 200, 200, 210)
            } else if val > 0.45 {
                egui::Color32::from_rgba_premultiplied(200, 175, 70, 200)
            } else {
                egui::Color32::from_rgba_premultiplied(140, 120, 55, 170)
            };
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(bx, by), egui::vec2(bar_w_s, bh)),
                0.0,
                color,
            );

            // Glow cap
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(bx, by), egui::vec2(bar_w_s, 2.0)),
                0.0,
                egui::Color32::from_rgba_premultiplied(255, 255, 255, 120),
            );
        }

        // "SIG" label
        painter.text(
            egui::pos2(bar_x_start - 22.0, bar_y_base + 1.0),
            egui::Align2::LEFT_CENTER,
            "SIG",
            egui::FontId::monospace(7.0),
            egui::Color32::from_rgb(100, 85, 40),
        );

        // Tooltip over signal bars region
        let sig_region = egui::Rect::from_min_max(
            egui::pos2(bar_x_start - 24.0, rect.top()),
            egui::pos2(bar_x_start + 5.0 * (bar_w_s + bar_gap_s), rect.bottom()),
        );
        let sig_resp = ui.allocate_rect(sig_region, egui::Sense::hover());
        sig_resp.on_hover_text("Signal bars \u{2014} the five most recent activity samples (same feed as the status-bar meter).\nBar height reflects connection event intensity; the brightest tier marks threat activity.");

        // Frames only while something here moves: bars easing to new data, or
        // the glow breathing while you're at the window. Idle costs nothing
        // (this used to be an unconditional 12 fps that kept the whole app
        // drawing; before that, an unconditional `request_repaint()`).
        if easing {
            ctx.request_repaint_after(std::time::Duration::from_millis(50));
        } else if breathing {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }
    }
}

// ── Signal meter (status bar) ──────────────────────────────────────

pub struct SignalMeter {
    bars:   usize,
    values: Vec<f32>,
}

impl SignalMeter {
    pub fn new(bars: usize) -> Self {
        Self {
            bars,
            values: vec![0.0; bars],
        }
    }

    pub fn push_activity(&mut self, level: f32) {
        self.values.remove(0);
        self.values.push(level.clamp(0.0, 1.0));
    }

    /// The newest `n` samples (oldest first), for the title-bar SIG bars.
    pub fn tail(&self, n: usize) -> Vec<f32> {
        let k = self.values.len().saturating_sub(n);
        self.values[k..].to_vec()
    }

    pub fn decay(&mut self) {
        for v in &mut self.values {
            *v = (*v - 0.04).max(0.0);
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        let total_w = self.bars as f32 * 8.0;
        let h = 20.0;
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(total_w, h), egui::Sense::hover());
        resp.on_hover_text("Activity meter \u{2014} scrolling history of connection events.\nEach bar represents a recent time slice.\nRed = threat detected, Green = normal traffic.");
        let painter = ui.painter_at(rect);

        let bar_w = total_w / self.bars as f32 - 1.0;

        for (i, &v) in self.values.iter().enumerate() {
            let bh = (v * (h - 2.0)).max(2.0);
            let bx = rect.left() + i as f32 * (bar_w + 1.0);
            let by = rect.bottom() - bh;

            // Trough
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(bx, rect.top() + 1.0), egui::vec2(bar_w, h - 2.0)),
                0.0,
                egui::Color32::from_rgb(20, 20, 20),
            );

            // Lit bar
            let color = if v > 0.7 {
                egui::Color32::from_rgba_premultiplied(255, 180, 180, 220)
            } else if v > 0.35 {
                egui::Color32::from_rgba_premultiplied(190, 165, 60, 200)
            } else {
                egui::Color32::from_rgba_premultiplied(110, 95, 45, 160)
            };
            painter.rect_filled(
                egui::Rect::from_min_size(egui::pos2(bx, by), egui::vec2(bar_w, bh)),
                0.0,
                color,
            );
        }
    }
}
