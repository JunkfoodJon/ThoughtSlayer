//! The phosphor plate: ThoughtSlayer's palette, type and shared widgets.
//!
//! Every colour, size and drawn control the app uses comes from here so the
//! screens read as one system (PHILOSOPHY tenet 6). Extend this set; don't
//! start a parallel one.

use eframe::egui;

// ── Classification accent colours — warm phosphor, CRT-safe ────────

pub const COLOR_FRIEND:  egui::Color32 = egui::Color32::from_rgb(166, 212, 171);
pub const COLOR_FOE:     egui::Color32 = egui::Color32::from_rgb(236, 140, 130);
pub const COLOR_UNKNOWN: egui::Color32 = egui::Color32::from_rgb(204, 192, 136);

/// ROUTINE — explained by the evidence (INTELLIGENCE_BATCH2 C2). A quiet,
/// desaturated phosphor: calmer than UNKNOWN's gold, and deliberately NOT
/// FRIEND green — it is an explanation, not a trust mark.
pub const COLOR_ROUTINE:        egui::Color32 = egui::Color32::from_rgb(150, 144, 120);
pub const COLOR_ROUTINE_BG:     egui::Color32 = COLOR_BG;
pub const COLOR_ROUTINE_BG_ALT: egui::Color32 = COLOR_BG;
pub const COLOR_ROUTINE_PILL:   egui::Color32 = egui::Color32::from_rgb(26, 24, 18);

/// FROZEN (FREEZE, INTELLIGENCE_BATCH2 A1): an ice-phosphor cyan — a state the
/// user put a program in, distinct from every verdict colour.
pub const COLOR_FROZEN:    egui::Color32 = egui::Color32::from_rgb(136, 194, 214);
pub const COLOR_FROZEN_BG: egui::Color32 = egui::Color32::from_rgb(14, 34, 42);

/// Grouped MONITOR: a program's header band, its rules and the tree line
/// tying its connections to it.
pub const COLOR_GROUP_BG:   egui::Color32 = egui::Color32::from_rgb(17, 16, 12);
pub const COLOR_GROUP_RULE: egui::Color32 = egui::Color32::from_rgb(34, 31, 21);
pub const COLOR_TREE:       egui::Color32 = egui::Color32::from_rgb(52, 47, 31);
/// The Windows service a process runs ("SSDP Discovery") — secondary text.
pub const COLOR_SERVICE:    egui::Color32 = egui::Color32::from_rgb(174, 158, 110);
/// Open ports with no conversation — the LISTEN state hue, quietened.
pub const COLOR_LISTEN:      egui::Color32 = egui::Color32::from_rgb(120, 172, 190);
pub const COLOR_LISTEN_PILL: egui::Color32 = egui::Color32::from_rgb(13, 26, 30);
/// Inbound on the map (U5): a conversation someone else opened. A violet
/// phosphor — distinct from every verdict, state and reach colour.
pub const COLOR_INBOUND:     egui::Color32 = egui::Color32::from_rgb(184, 152, 222);

/// EXPOSURE reach pill (fg, bg): the wider a door reaches, the warmer it
/// reads — a public address in alarm red, loopback nearly silent.
pub fn reach_pill(r: crate::core::exposure::Reach) -> (egui::Color32, egui::Color32) {
    use crate::core::exposure::Reach;
    match r {
        Reach::Internet     => (SEV_CRITICAL, egui::Color32::from_rgb(64, 16, 16)),
        Reach::Everywhere   => (SEV_MEDIUM, egui::Color32::from_rgb(52, 42, 16)),
        Reach::Network      => (P_PHOSPHOR, egui::Color32::from_rgb(34, 30, 14)),
        Reach::Link         => (COLOR_ROUTINE, COLOR_ROUTINE_PILL),
        Reach::ThisComputer => (egui::Color32::from_rgb(120, 118, 108), egui::Color32::from_rgb(20, 20, 17)),
    }
}

/// Network-type tag in the ORG column (C5): big platforms and CDNs read
/// quiet; rented servers and home connections — the ones worth a second look
/// for an unfamiliar program — read warmer.
pub fn infra_pill(t: crate::core::infra::Infra) -> (egui::Color32, egui::Color32) {
    use crate::core::infra::Infra;
    match t {
        Infra::Cdn | Infra::Cloud | Infra::Education => (COLOR_TEXT_2, egui::Color32::from_rgb(21, 19, 15)),
        Infra::Hosting | Infra::Home | Infra::Mobile => (egui::Color32::from_rgb(240, 188, 120), egui::Color32::from_rgb(36, 28, 16)),
        Infra::Vpn => (COLOR_LISTEN, COLOR_LISTEN_PILL),
    }
}

/// Safety check (U1): one line's mark → (glyph, colour).
pub fn check_mark(m: crate::core::safety_check::Mark) -> (&'static str, egui::Color32) {
    use crate::core::safety_check::Mark;
    match m {
        Mark::Good  => ("\u{2714}", EVIDENCE_POS),
        Mark::Note  => ("\u{25CF}", COLOR_GOLD),
        Mark::Blind => ("\u{25CB}", SEV_MEDIUM),
        Mark::Look  => ("\u{25B2}", SEV_HIGH),
        Mark::Act   => ("\u{25C9}", SEV_CRITICAL),
    }
}

/// Safety check (U1): the answer's colour — green only when earned.
pub fn check_answer(a: crate::core::safety_check::Answer) -> egui::Color32 {
    use crate::core::safety_check::Answer;
    match a {
        Answer::Yes        => EVIDENCE_POS,
        Answer::YesPartial => SEV_MEDIUM,
        Answer::Look       => SEV_HIGH,
        Answer::ActNow     => SEV_CRITICAL,
    }
}

/// Evidence ledger bar: facts that explain a connection / count against it.
pub const EVIDENCE_POS: egui::Color32 = egui::Color32::from_rgb(116, 178, 124);
pub const EVIDENCE_NEG: egui::Color32 = egui::Color32::from_rgb(214, 112, 94);

// ── Row background tints ───────────────────────────────────────────

pub const COLOR_FRIEND_BG:      egui::Color32 = egui::Color32::from_rgb(11, 19, 12);
pub const COLOR_FOE_BG:         egui::Color32 = egui::Color32::from_rgb(40, 13, 12);
pub const COLOR_UNKNOWN_BG:     egui::Color32 = COLOR_BG;
pub const COLOR_FRIEND_BG_ALT:  egui::Color32 = egui::Color32::from_rgb(11, 19, 12);
pub const COLOR_FOE_BG_ALT:     egui::Color32 = egui::Color32::from_rgb(40, 13, 12);
pub const COLOR_UNKNOWN_BG_ALT: egui::Color32 = COLOR_BG;

// ── General palette ────────────────────────────────────────────────
// Eye-strain pass (2026-11-16): the ground is lifted off pure black and the
// text brought down, so bright glyphs stop blooming against it. Contrast on
// the plate: text 12:1, secondary 7.8:1, dim 4.7:1 (nothing below 4.5:1).

pub const COLOR_TEXT:      egui::Color32 = egui::Color32::from_rgb(212, 204, 182);
/// Secondary text: details, explanations, the second line.
pub const COLOR_TEXT_2:    egui::Color32 = egui::Color32::from_rgb(170, 162, 140);
pub const COLOR_TEXT_DIM:  egui::Color32 = egui::Color32::from_rgb(132, 125, 107);
/// The plate: the window's ground.
pub const COLOR_BG:        egui::Color32 = egui::Color32::from_rgb(11, 10, 8);
pub const COLOR_BG_ALT:    egui::Color32 = egui::Color32::from_rgb(14, 13, 10);
#[allow(dead_code)] // palette constant, kept for completeness
pub const COLOR_HEADER:    egui::Color32 = egui::Color32::from_rgb(14, 13, 10);
/// Panel fill, one step above the plate; raised and hovered steps above it.
pub const COLOR_PANEL:     egui::Color32 = egui::Color32::from_rgb(15, 14, 11);
pub const COLOR_PANEL_2:   egui::Color32 = egui::Color32::from_rgb(22, 20, 15);
pub const COLOR_PANEL_3:   egui::Color32 = egui::Color32::from_rgb(31, 28, 20);
/// Hairlines: quiet warm greys, so structure reads without glare.
/// Bars and docks share the plate's own fill (`COLOR_BG`) and are told apart
/// by one of these lines, not by a band of a different shade.
pub const COLOR_HAIR:      egui::Color32 = egui::Color32::from_rgb(30, 27, 19);
pub const COLOR_HAIR_2:    egui::Color32 = egui::Color32::from_rgb(56, 50, 32);
pub const COLOR_BORDER:    egui::Color32 = COLOR_HAIR;
pub const COLOR_SELECTION: egui::Color32 = egui::Color32::from_rgb(40, 35, 20);

// ── CRT effect colours ────────────────────────────────────────────

pub const P_PHOSPHOR:   egui::Color32 = egui::Color32::from_rgb(198, 172, 96);
/// Scanline darkness. Kept faint: at 28 every line of text was visibly striped.
pub const P_SCAN_ALPHA: u8 = 9;
#[allow(dead_code)] // palette constant, kept for completeness
pub const P_VIGN_ALPHA: u8 = 130;
/// The chromatic edge on primary buttons and the wordmark (red / cyan fringe).
pub const P_FRINGE_RED:  egui::Color32 = egui::Color32::from_rgba_premultiplied(153, 42, 36, 153);
pub const P_FRINGE_CYAN: egui::Color32 = egui::Color32::from_rgba_premultiplied(50, 110, 140, 140);

// ── Hazard / industrial colours ────────────────────────────────────

pub const HAZARD_YELLOW: egui::Color32 = egui::Color32::from_rgb(180, 154, 58);
pub const HAZARD_DARK:   egui::Color32 = egui::Color32::from_rgb(30, 25, 12);
pub const COLOR_GOLD:       egui::Color32 = egui::Color32::from_rgb(184, 158, 76);
#[allow(dead_code)] // palette constant, kept for completeness
pub const COLOR_GOLD_DIM:   egui::Color32 = egui::Color32::from_rgb(100, 85, 35);
pub const COLOR_GOLD_BRIGHT: egui::Color32 = egui::Color32::from_rgb(226, 198, 112);
/// Ink on a gold fill (primary buttons, hot badges).
pub const COLOR_INK:        egui::Color32 = egui::Color32::from_rgb(20, 15, 3);

// ── Severity ───────────────────────────────────────────────────────
// One ranking palette for incidents, the Field Guide and anything else that
// says how serious something is.
pub const SEV_MEDIUM:   egui::Color32 = egui::Color32::from_rgb(234, 196, 100);
pub const SEV_HIGH:     egui::Color32 = egui::Color32::from_rgb(236, 150, 84);
pub const SEV_CRITICAL: egui::Color32 = egui::Color32::from_rgb(238, 86, 82);

// ── Window chrome ──────────────────────────────────────────────────

/// One 36 px bar: mascot, wordmark, views, command palette, posture, window
/// buttons (it replaced a 70 px title bar plus a toolbar row, then a 48 px bar).
pub const TITLE_BAR_HEIGHT: f32 = 36.0;

// ── Control heights ────────────────────────────────────────────────
// One compact set, so bars stack to as little chrome as they can.
/// Buttons: regular and small.
pub const BTN_H: f32 = 26.0;
pub const BTN_H_SM: f32 = 22.0;
/// Chips, segmented controls and search fields share one height.
pub const CTRL_H: f32 = 24.0;
/// Tabs below the title bar (dock, Action Center).
pub const TAB_H: f32 = 26.0;
/// One menu row.
pub const MENU_ROW_H: f32 = 25.0;
/// Verdict pills and severity tags.
pub const PILL_H: f32 = 18.0;

// ── Type scale ─────────────────────────────────────────────────────
// One shared scale so grids, tabs and overlays read as a single system.
// Nothing user-facing goes below `FS_XS`.

pub const FS_XS: f32 = 11.0;  // captions, labels, legends
pub const FS_SM: f32 = 12.0;  // secondary text, tab labels, grid headers
pub const FS_MD: f32 = 13.0;  // body and grid text
pub const FS_LG: f32 = 15.0;  // emphasized values, panel titles
pub const FS_XL: f32 = 20.0;  // a section's one big line
/// One answer per screen: the dashboard verdict, the safety check's answer
/// (drawn in the display face).
pub const FS_HERO: f32 = 26.0;
/// Display sizes for big numbers and verdicts (VT323).
pub const FS_DISPLAY: f32 = 34.0;
pub const FS_DISPLAY_LG: f32 = 44.0;

/// Faint separator between grid rows / sections.
pub const COLOR_RULE: egui::Color32 = egui::Color32::from_rgb(20, 18, 14);

// ── Fonts ──────────────────────────────────────────────────────────

const FAMILY_DISPLAY: &str = "display";
const FAMILY_STRONG: &str = "strong";

/// The UI face (JetBrains Mono).
pub fn mono(size: f32) -> egui::FontId { egui::FontId::monospace(size) }
/// The UI face at medium weight, for labels, buttons and titles.
pub fn strong(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name(FAMILY_STRONG.into()))
}
/// The display face (VT323) for verdicts, big numbers and the wordmark.
pub fn display(size: f32) -> egui::FontId {
    egui::FontId::new(size, egui::FontFamily::Name(FAMILY_DISPLAY.into()))
}

/// An uppercase, letter-spaced label (panel titles, column heads, captions).
pub fn lbl(text: &str) -> egui::RichText {
    egui::RichText::new(text.to_uppercase()).font(strong(FS_XS)).color(COLOR_TEXT_DIM)
        .extra_letter_spacing(0.8)
}

/// A letter-spaced single-line galley for custom painters.
pub fn spaced(painter: &egui::Painter, text: &str, font: egui::FontId, color: egui::Color32,
              spacing: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::default();
    job.append(text, 0.0, egui::TextFormat {
        font_id: font, color, extra_letter_spacing: spacing, ..Default::default()
    });
    painter.layout_job(job)
}

// ── Panels ─────────────────────────────────────────────────────────

/// The panel frame: one step above the plate, a quiet hairline, 4 px corners.
pub fn panel_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(COLOR_PANEL)
        .stroke(egui::Stroke::new(1.0_f32, COLOR_HAIR))
        .rounding(4.0)
        .inner_margin(egui::Margin::same(10.0))
}

/// Bezel ticks: 8 px at each corner of a panel, and only when they say
/// something: a plain panel (`P_PHOSPHOR`) carries its hairline alone, a foe
/// or warning panel passes its colour and gets the ticks.
pub fn paint_bezel(painter: &egui::Painter, rect: egui::Rect, col: egui::Color32) {
    if col == P_PHOSPHOR { return; }
    let s = egui::Stroke::new(1.0_f32, col.gamma_multiply(0.6));
    let r = rect.expand(0.5);
    let k = 8.0_f32.min(r.width() / 3.0).min(r.height() / 3.0);
    for (corner, dx, dy) in [
        (r.left_top(), 1.0, 1.0), (r.right_top(), -1.0, 1.0),
        (r.left_bottom(), 1.0, -1.0), (r.right_bottom(), -1.0, -1.0),
    ] {
        painter.line_segment([corner, corner + egui::vec2(k * dx, 0.0)], s);
        painter.line_segment([corner, corner + egui::vec2(0.0, k * dy)], s);
    }
}

/// A panel: frame plus bezel ticks around whatever `add` draws.
pub fn panel<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    panel_with(ui, panel_frame(), P_PHOSPHOR, add)
}

/// A panel with its own frame and tick colour (a foe panel edges red).
pub fn panel_with<R>(ui: &mut egui::Ui, frame: egui::Frame, tick: egui::Color32,
                     add: impl FnOnce(&mut egui::Ui) -> R) -> egui::InnerResponse<R> {
    let ir = frame.show(ui, add);
    paint_bezel(ui.painter(), ir.response.rect, tick);
    // The dashboard's plate wraps its contours round every panel.
    crate::ui::crt::plate_note_rect(ui.ctx(), ir.response.rect);
    ir
}

/// A panel heading: an uppercase label, then a faint rule fading to the edge.
pub fn panel_head(ui: &mut egui::Ui, title: &str, accent: Option<egui::Color32>) {
    ui.horizontal(|ui| {
        let t = lbl(title);
        ui.label(match accent { Some(c) => t.color(c), None => t });
        let w = ui.available_width();
        if w > 24.0 {
            let (r, _) = ui.allocate_exact_size(egui::vec2(w, 7.0), egui::Sense::hover());
            paint_rule(ui.painter(), r);
        }
    });
}

/// The fading rule: one hairline that fades out to the right (it was a row
/// of gold ticks, which shimmered beside text).
pub fn paint_rule(painter: &egui::Painter, rect: egui::Rect) {
    if rect.width() < 2.0 { return; }
    let y = rect.center().y.round() + 0.5;
    let mut mesh = egui::Mesh::default();
    let (l, m, r) = (rect.left(), rect.left() + rect.width() * 0.5, rect.right());
    let (on, off) = (COLOR_HAIR_2, egui::Color32::TRANSPARENT);
    for (x, c) in [(l, on), (m, on), (r, off)] {
        mesh.colored_vertex(egui::pos2(x, y - 0.5), c);
        mesh.colored_vertex(egui::pos2(x, y + 0.5), c);
    }
    for k in [0u32, 2] {
        mesh.add_triangle(k, k + 1, k + 3);
        mesh.add_triangle(k, k + 3, k + 2);
    }
    painter.add(egui::Shape::mesh(mesh));
}

// ── Buttons ────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Btn {
    /// The one recommended action: a gold fill with a chromatic edge.
    Primary,
    /// Everyday actions: a gold hairline.
    Secondary,
    /// Actions that cut something off: red, hazard stripes on hover.
    Danger,
    /// Low-weight actions: text only.
    Quiet,
    /// The recommended action when it cuts something off (Freeze a FOE): solid red.
    DangerPrimary,
    /// A toggle that is on (Hold while holding): gold hairline on a gold tint.
    On,
}

/// A drawn button. `small` = `BTN_H_SM` tall, else `BTN_H`. Disabled buttons should
/// say why with `on_disabled_hover_text` / `on_hover_text`.
pub fn button(ui: &mut egui::Ui, kind: Btn, label: &str, small: bool, enabled: bool) -> egui::Response {
    let h = if small { BTN_H_SM } else { BTN_H };
    let fs = if small { FS_XS } else { FS_SM - 0.5 };
    let pad = if small { 8.0 } else { 11.0 };
    let base = match kind {
        Btn::Primary => COLOR_INK,
        Btn::Danger => COLOR_FOE,
        Btn::Quiet => COLOR_TEXT_2,
        Btn::Secondary => COLOR_TEXT,
        Btn::DangerPrimary => egui::Color32::from_rgb(255, 244, 242),
        Btn::On => COLOR_GOLD_BRIGHT,
    };
    let galley = spaced(ui.painter(), &label.to_uppercase(), strong(fs), base, 0.6);
    let size = egui::vec2(galley.size().x + pad * 2.0, h);
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(size, sense);
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let hov = enabled && resp.hovered();
        let dim = if enabled { 1.0 } else { 0.42 };
        let r = 4.0;
        let mut text = base;
        match kind {
            Btn::Primary => {
                let fill = if hov { COLOR_GOLD_BRIGHT } else { P_PHOSPHOR };
                // A flat gold fill (the red / cyan fringe behind it is gone:
                // it blurred the edge of the one recommended action).
                p.rect_filled(rect, r, fill.gamma_multiply(dim));
            }
            Btn::Secondary => {
                if hov { p.rect_filled(rect, r, COLOR_PANEL_3); }
                p.rect_stroke(rect, r, egui::Stroke::new(1.0_f32, if hov { P_PHOSPHOR } else { COLOR_HAIR_2 }));
                if hov { text = COLOR_GOLD_BRIGHT; }
            }
            Btn::Danger => {
                if hov {
                    paint_stripes(p, rect.shrink(1.0), SEV_CRITICAL.gamma_multiply(0.18), 6.0);
                    text = egui::Color32::from_rgb(255, 217, 213);
                }
                p.rect_stroke(rect, r, egui::Stroke::new(1.0_f32,
                    if hov { SEV_CRITICAL } else { egui::Color32::from_rgb(98, 40, 36) }));
            }
            Btn::Quiet => {
                if hov { p.rect_filled(rect, r, COLOR_PANEL_2); text = COLOR_GOLD_BRIGHT; }
            }
            Btn::DangerPrimary => {
                if hov { p.rect_filled(rect.expand(3.0), r + 3.0, SEV_CRITICAL.gamma_multiply(0.18)); }
                p.rect_filled(rect, r, (if hov { egui::Color32::from_rgb(255, 90, 78) } else { egui::Color32::from_rgb(224, 70, 60) }).gamma_multiply(dim));
                p.rect_stroke(rect, r, egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(255, 106, 94).gamma_multiply(dim)));
                if hov { text = egui::Color32::WHITE; }
            }
            Btn::On => {
                p.rect_filled(rect, r, P_PHOSPHOR.gamma_multiply(0.14));
                p.rect_stroke(rect, r, egui::Stroke::new(1.0_f32, P_PHOSPHOR));
            }
        }
        if resp.has_focus() {
            p.rect_stroke(rect.expand(2.0), r + 1.0, egui::Stroke::new(1.0_f32, COLOR_GOLD_BRIGHT));
        }
        let pos = rect.center() - galley.size() / 2.0;
        p.galley_with_override_text_color(pos, galley, text.gamma_multiply(dim));
    }
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

/// Diagonal hazard stripes inside `rect` (135°, `w` px bands).
pub fn paint_stripes(p: &egui::Painter, rect: egui::Rect, col: egui::Color32, w: f32) {
    let p = p.with_clip_rect(rect.intersect(p.clip_rect()));
    let mut x = rect.left() - rect.height();
    while x < rect.right() {
        let a = egui::pos2(x, rect.bottom());
        let b = egui::pos2(x + rect.height(), rect.top());
        p.line_segment([a, b], egui::Stroke::new(w * 0.7, col));
        x += w * 2.0;
    }
}

/// A square icon button with a hairline that lights on hover. `icon` paints
/// the glyph into the given rect with the given colour.
pub fn icon_button(ui: &mut egui::Ui, size: f32, enabled: bool,
                   icon: impl FnOnce(&egui::Painter, egui::Rect, egui::Color32)) -> egui::Response {
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(size, size), sense);
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let hov = enabled && resp.hovered();
        let r = if resp.is_pointer_button_down_on() { rect.translate(egui::vec2(0.0, 1.0)) } else { rect };
        // Bare until hovered: the glyph alone says what it is.
        if hov {
            p.rect_filled(r, 4.0, COLOR_PANEL_3);
            p.rect_stroke(r, 4.0, egui::Stroke::new(1.0_f32, COLOR_HAIR_2));
        }
        let col = if !enabled { COLOR_TEXT_DIM.gamma_multiply(0.6) } else if hov { COLOR_GOLD_BRIGHT } else { COLOR_TEXT_2 };
        icon(p, r.shrink(size * 0.3), col);
    }
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

// ── Verdict marks and pills ────────────────────────────────────────
// Meaning never rides on colour alone: every verdict has a shape and a word.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mark { Friend, Foe, Unknown, Routine, Frozen, Listening }

impl Mark {
    pub fn word(self) -> &'static str {
        match self {
            Mark::Friend => "FRIEND", Mark::Foe => "FOE", Mark::Unknown => "UNKNOWN",
            Mark::Routine => "ROUTINE", Mark::Frozen => "FROZEN", Mark::Listening => "LISTENING",
        }
    }
    /// (text, fill, edge) for the pill.
    pub fn colors(self) -> (egui::Color32, egui::Color32, egui::Color32) {
        let t = |c: egui::Color32, f: f32, e: f32| (c, c.gamma_multiply(f), c.gamma_multiply(e));
        match self {
            Mark::Friend => t(COLOR_FRIEND, 0.10, 0.30),
            Mark::Foe => (egui::Color32::from_rgb(255, 224, 220), SEV_CRITICAL.gamma_multiply(0.24),
                          SEV_CRITICAL.gamma_multiply(0.65)),
            Mark::Unknown => t(COLOR_UNKNOWN, 0.08, 0.28),
            Mark::Routine => t(COLOR_ROUTINE, 0.08, 0.22),
            Mark::Frozen => t(COLOR_FROZEN, 0.10, 0.32),
            Mark::Listening => t(COLOR_LISTEN, 0.08, 0.26),
        }
    }
    /// The shape's own colour (a FOE diamond is solid red).
    pub fn ink(self) -> egui::Color32 {
        match self {
            Mark::Foe => SEV_CRITICAL,
            _ => self.colors().0,
        }
    }
}

/// Paint a verdict's shape, `s` px across, centred on `c`.
pub fn paint_mark(p: &egui::Painter, c: egui::Pos2, s: f32, m: Mark, col: egui::Color32) {
    let h = s / 2.0;
    match m {
        Mark::Friend => { p.circle_filled(c, h, col); }
        Mark::Foe => {
            let pts = vec![c + egui::vec2(0.0, -h * 1.15), c + egui::vec2(h * 1.15, 0.0),
                           c + egui::vec2(0.0, h * 1.15), c + egui::vec2(-h * 1.15, 0.0)];
            p.add(egui::Shape::convex_polygon(pts, col, egui::Stroke::NONE));
        }
        Mark::Unknown => { p.circle_stroke(c, h - 0.75, egui::Stroke::new(1.5_f32, col)); }
        Mark::Routine => { p.rect_filled(egui::Rect::from_center_size(c, egui::vec2(s, 2.0)), 0.0, col); }
        Mark::Frozen => {
            p.rect_stroke(egui::Rect::from_center_size(c, egui::vec2(s - 1.5, s - 1.5)), 0.0,
                egui::Stroke::new(1.5_f32, col));
        }
        Mark::Listening => {
            p.circle_filled(c, h * 0.45, col);
            p.circle_stroke(c, h, egui::Stroke::new(1.2_f32, col));
        }
    }
}

/// A verdict pill: shape + word. `text` overrides the word.
pub fn pill(ui: &mut egui::Ui, m: Mark, text: Option<&str>) -> egui::Response {
    let (fg, fill, edge) = m.colors();
    let word = text.unwrap_or(m.word()).to_uppercase();
    let galley = spaced(ui.painter(), &word, strong(FS_XS - 0.5), fg, 0.6);
    let size = egui::vec2(galley.size().x + 27.0, PILL_H);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());
    if ui.is_rect_visible(rect) {
        paint_pill_at(ui.painter(), rect, m, galley, fill, edge, fg);
    }
    resp
}

/// Paint a pill into a given rect (for grids that lay out by hand).
///
/// Only the states that ask for attention or that the user set are boxed (FOE,
/// FROZEN). The everyday verdicts are the shape and the word alone: a table
/// of forty boxed "UNKNOWN"s was forty boxes to read past.
pub fn paint_pill_at(p: &egui::Painter, rect: egui::Rect, m: Mark, galley: std::sync::Arc<egui::Galley>,
                     fill: egui::Color32, edge: egui::Color32, fg: egui::Color32) {
    let boxed = matches!(m, Mark::Foe | Mark::Frozen);
    if boxed {
        p.rect_filled(rect, 3.0, fill);
        p.rect_stroke(rect, 3.0, egui::Stroke::new(1.0_f32, edge));
    }
    let x = if boxed { rect.left() + 10.5 } else { rect.left() + 4.5 };
    paint_mark(p, egui::pos2(x, rect.center().y), 7.0, m, m.ink());
    p.galley_with_override_text_color(
        egui::pos2(x + 9.5, rect.center().y - galley.size().y / 2.0), galley, fg);
}

/// A pill sized for `word`, painted at `left_center` (hand-laid grids).
/// Returns the pill's rect.
pub fn paint_pill(p: &egui::Painter, left_center: egui::Pos2, m: Mark, word: Option<&str>) -> egui::Rect {
    let (fg, fill, edge) = m.colors();
    let g = spaced(p, &word.unwrap_or(m.word()).to_uppercase(), strong(FS_XS - 0.5), fg, 0.6);
    let rect = egui::Rect::from_min_size(egui::pos2(left_center.x, left_center.y - PILL_H / 2.0),
        egui::vec2(g.size().x + 27.0, PILL_H));
    paint_pill_at(p, rect, m, g, fill, edge, fg);
    rect
}

/// A severity tag: solid colour, dark ink ("HIGH", "CRITICAL").
pub fn sev_tag(ui: &mut egui::Ui, word: &str, col: egui::Color32) -> egui::Response {
    let galley = spaced(ui.painter(), &word.to_uppercase(), strong(FS_XS - 0.5), COLOR_INK, 0.6);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(galley.size().x + 12.0, PILL_H), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, 3.0, col);
    p.galley(rect.center() - galley.size() / 2.0, galley, COLOR_INK);
    resp
}

// ── Menus ──────────────────────────────────────────────────────────

/// Side margin of popups and menus (rows paint past it, to the frame's edge).
pub const MENU_PAD: f32 = 8.0;

/// A menu's caption: the thing it acts on, as a letter-spaced label.
pub fn menu_title(ui: &mut egui::Ui, text: &str) {
    let w = ui.available_width().max(280.0);
    let (r, _) = ui.allocate_exact_size(egui::vec2(w, 22.0), egui::Sense::hover());
    let g = spaced(ui.painter(), &text.to_uppercase(), strong(FS_XS), COLOR_TEXT_DIM, 0.8);
    let g = if g.size().x > w - 24.0 {
        let mut job = egui::text::LayoutJob::single_section(text.to_uppercase(),
            egui::TextFormat { font_id: strong(FS_XS), color: COLOR_TEXT_DIM, ..Default::default() });
        job.wrap = egui::text::TextWrapping::truncate_at_width(w - 24.0);
        ui.painter().layout_job(job)
    } else { g };
    ui.painter().galley(egui::pos2(r.left() - MENU_PAD + 12.0, r.center().y - g.size().y / 2.0 + 1.0), g, COLOR_TEXT_DIM);
}

/// A hairline between menu sections.
pub fn menu_sep(ui: &mut egui::Ui) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 9.0), egui::Sense::hover());
    ui.painter().hline(r.x_range().expand(MENU_PAD), r.center().y, egui::Stroke::new(1.0_f32, COLOR_HAIR));
}

/// One menu row: glyph, label, and its key (or why it is off) on the right.
/// `MENU_ROW_H` tall; hover lights it gold. `danger` draws it in the FOE tint.
pub fn menu_item(ui: &mut egui::Ui, glyph: &str, label: &str, key: &str, danger: bool, enabled: bool) -> egui::Response {
    let w = ui.available_width().max(280.0);
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (r0, resp) = ui.allocate_exact_size(egui::vec2(w, MENU_ROW_H), sense);
    let r = r0.expand2(egui::vec2(MENU_PAD, 0.0));
    if ui.is_rect_visible(r0) {
        let p = ui.painter();
        let hov = enabled && resp.hovered();
        if hov { p.rect_filled(r, 0.0, P_PHOSPHOR.gamma_multiply(0.10)); }
        let col = if !enabled { COLOR_TEXT_DIM } else if danger { COLOR_FOE } else if hov { COLOR_GOLD_BRIGHT } else { COLOR_TEXT };
        let font = mono(FS_MD - 0.5);
        if glyph == "\u{29C9}" {
            // "Copy": two overlapping squares (the font has no ⧉).
            let c = egui::pos2(r.left() + 18.0, r.center().y);
            let s = egui::Stroke::new(1.2_f32, col);
            p.rect_stroke(egui::Rect::from_min_size(c + egui::vec2(-5.0, -5.0), egui::vec2(7.0, 7.0)), 0.5, s);
            p.rect_stroke(egui::Rect::from_min_size(c + egui::vec2(-2.0, -2.0), egui::vec2(7.0, 7.0)), 0.5, s);
        } else {
            let gg = p.layout_no_wrap(glyph.to_string(), font.clone(), col);
            p.galley(egui::pos2(r.left() + 12.0 + (12.0 - gg.size().x) / 2.0, r.center().y - gg.size().y / 2.0), gg, col);
        }
        let lg = p.layout_no_wrap(label.to_string(), font, col);
        p.galley(egui::pos2(r.left() + 34.0, r.center().y - lg.size().y / 2.0), lg, col);
        if !key.is_empty() {
            let kg = p.layout_no_wrap(key.to_string(), mono(FS_XS - 0.5), COLOR_TEXT_DIM);
            p.galley(egui::pos2(r.right() - 12.0 - kg.size().x, r.center().y - kg.size().y / 2.0), kg, COLOR_TEXT_DIM);
        }
    }
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

// ── Chips, segments, switches, keys ────────────────────────────────

/// A round filter chip: optional shape, `label`, then a bold count. Lit when `on`.
pub fn chip(ui: &mut egui::Ui, on: bool, label: &str, count: Option<&str>,
            mark: Option<Mark>) -> egui::Response {
    let lg = ui.painter().layout_no_wrap(label.to_string(), mono(FS_SM), COLOR_TEXT_2);
    let cg = count.map(|c| ui.painter().layout_no_wrap(c.to_string(), strong(FS_SM), COLOR_TEXT));
    let mw = if mark.is_some() { 15.0 } else { 0.0 };
    let w = 24.0 + mw + lg.size().x + cg.as_ref().map_or(0.0, |g| g.size().x + 8.0);
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w - 4.0, CTRL_H), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let hov = resp.hovered();
        // Lit when on; otherwise bare text until hovered (no ring per chip).
        let rr = CTRL_H / 2.0;
        if on {
            p.rect_filled(rect, rr, P_PHOSPHOR.gamma_multiply(0.12));
            p.rect_stroke(rect, rr, egui::Stroke::new(1.0_f32, P_PHOSPHOR.gamma_multiply(0.6)));
        } else if hov {
            p.rect_filled(rect, rr, COLOR_PANEL_2);
        }
        let mut x = rect.left() + 10.0;
        if let Some(m) = mark {
            paint_mark(p, egui::pos2(x + 3.5, rect.center().y), 7.0, m, m.ink());
            x += mw;
        }
        let tc = if on { COLOR_GOLD_BRIGHT } else if hov { COLOR_TEXT } else { COLOR_TEXT_2 };
        p.galley_with_override_text_color(egui::pos2(x, rect.center().y - lg.size().y / 2.0), lg.clone(), tc);
        x += lg.size().x + 8.0;
        if let Some(g) = cg {
            p.galley_with_override_text_color(egui::pos2(x, rect.center().y - g.size().y / 2.0), g,
                if on { COLOR_GOLD_BRIGHT } else { COLOR_TEXT });
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A segmented control; returns the newly picked index when one is clicked.
pub fn segmented(ui: &mut egui::Ui, id: &str, current: usize, options: &[&str]) -> Option<usize> {
    let font = mono(FS_SM - 0.5);
    let gs: Vec<_> = options.iter()
        .map(|o| ui.painter().layout_no_wrap(o.to_string(), font.clone(), COLOR_TEXT_2)).collect();
    let w: f32 = gs.iter().map(|g| g.size().x + 20.0).sum();
    let (rect, _) = ui.allocate_exact_size(egui::vec2(w, CTRL_H), egui::Sense::hover());
    let mut picked = None;
    let mut x = rect.left();
    for (i, g) in gs.into_iter().enumerate() {
        let r = egui::Rect::from_min_size(egui::pos2(x, rect.top()), egui::vec2(g.size().x + 20.0, CTRL_H));
        let resp = ui.interact(r, egui::Id::new((id, i)), egui::Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let p = ui.painter();
        let on = i == current;
        if on { p.rect_filled(r, 0.0, P_PHOSPHOR.gamma_multiply(0.14)); }
        else if resp.hovered() { p.rect_filled(r, 0.0, COLOR_PANEL_2); }
        if i > 0 { p.vline(r.left(), r.y_range(), egui::Stroke::new(1.0_f32, COLOR_HAIR)); }
        p.galley_with_override_text_color(r.center() - g.size() / 2.0, g,
            if on { COLOR_GOLD_BRIGHT } else if resp.hovered() { COLOR_TEXT } else { COLOR_TEXT_2 });
        if resp.clicked() { picked = Some(i); }
        x = r.right();
    }
    ui.painter().rect_stroke(rect, 4.0, egui::Stroke::new(1.0_f32, COLOR_HAIR));
    picked
}

/// An on/off switch; flips `on` when clicked.
pub fn switch(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let (rect, mut resp) = ui.allocate_exact_size(egui::vec2(34.0, 18.0), egui::Sense::click());
    if resp.clicked() { *on = !*on; resp.mark_changed(); }
    let t = ui.ctx().animate_bool_with_time(resp.id, *on, 0.18);
    let p = ui.painter();
    if *on { p.rect_filled(rect, 9.0, P_PHOSPHOR.gamma_multiply(0.15)); }
    p.rect_stroke(rect, 9.0, egui::Stroke::new(1.0_f32, if *on { P_PHOSPHOR } else { COLOR_HAIR_2 }));
    let c = egui::pos2(rect.left() + 8.0 + 16.0 * t, rect.center().y);
    p.circle_filled(c, 6.0, if *on { COLOR_GOLD_BRIGHT } else { COLOR_TEXT_DIM });
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// A search field: hairline box, magnifier, the text, and its key on the right.
pub fn search_field(ui: &mut egui::Ui, id: &str, text: &mut String, hint_text: &str, w: f32, key: Option<&str>) -> egui::Response {
    let (fr, _) = ui.allocate_exact_size(egui::vec2(w, CTRL_H + 2.0), egui::Sense::hover());
    let focused = ui.memory(|m| m.has_focus(egui::Id::new(id)));
    let p = ui.painter();
    p.rect_filled(fr, 4.0, COLOR_BG.gamma_multiply(0.8));
    p.rect_stroke(fr, 4.0, egui::Stroke::new(1.0_f32, if focused { P_PHOSPHOR } else { COLOR_HAIR }));
    let ic = egui::pos2(fr.left() + 15.0, fr.center().y);
    p.circle_stroke(ic - egui::vec2(1.0, 1.0), 4.2, egui::Stroke::new(1.3_f32, COLOR_TEXT_DIM));
    p.line_segment([ic + egui::vec2(2.2, 2.2), ic + egui::vec2(5.2, 5.2)], egui::Stroke::new(1.3_f32, COLOR_TEXT_DIM));
    let mut right = fr.right() - 8.0;
    if let Some(k) = key {
        let kg = p.layout_no_wrap(k.to_string(), mono(FS_XS - 1.0), COLOR_TEXT_2);
        let kr = egui::Rect::from_min_size(egui::pos2(fr.right() - 8.0 - kg.size().x - 10.0,
            fr.center().y - (kg.size().y + 5.0) / 2.0), kg.size() + egui::vec2(10.0, 5.0));
        right = kr.left() - 8.0;
        paint_kbd(p, kr, kg);
    }
    let te = egui::Rect::from_min_max(egui::pos2(fr.left() + 28.0, fr.top() + 4.0), egui::pos2(right, fr.bottom() - 4.0));
    ui.put(te, egui::TextEdit::singleline(text).id(egui::Id::new(id)).frame(false)
        .font(mono(FS_MD)).hint_text(hint(hint_text)).desired_width(te.width()))
}

/// A keycap ("Ctrl K", "Esc").
pub fn kbd(ui: &mut egui::Ui, key: &str) -> egui::Response {
    let g = ui.painter().layout_no_wrap(key.to_string(), mono(FS_XS - 1.0), COLOR_TEXT_2);
    let (rect, resp) = ui.allocate_exact_size(g.size() + egui::vec2(10.0, 5.0), egui::Sense::hover());
    paint_kbd(ui.painter(), rect, g);
    resp
}

/// Paint a keycap into `rect`.
pub fn paint_kbd(p: &egui::Painter, rect: egui::Rect, g: std::sync::Arc<egui::Galley>) {
    p.rect_stroke(rect, 3.0, egui::Stroke::new(1.0_f32, COLOR_HAIR_2));
    p.hline(rect.x_range().shrink(1.0), rect.bottom() - 0.5, egui::Stroke::new(2.0_f32, COLOR_HAIR_2));
    p.galley(rect.center() - g.size() / 2.0 - egui::vec2(0.0, 1.0), g, COLOR_TEXT_2);
}

/// A count badge on a tab ("2"): gold, or orange when `hot`. Returns its width.
pub fn paint_badge(p: &egui::Painter, left_center: egui::Pos2, text: &str, hot: bool) -> f32 {
    let g = p.layout_no_wrap(text.to_string(), strong(FS_XS - 1.0),
        if hot { COLOR_INK } else { COLOR_GOLD_BRIGHT });
    let w = (g.size().x + 10.0).max(18.0);
    let r = egui::Rect::from_min_size(egui::pos2(left_center.x, left_center.y - 9.0), egui::vec2(w, 18.0));
    p.rect_filled(r, 9.0, if hot { SEV_HIGH } else { P_PHOSPHOR.gamma_multiply(0.16) });
    p.galley(r.center() - g.size() / 2.0, g, COLOR_INK);
    w
}

/// Evidence bar: a ticked track with a ticked fill to `frac`.
pub fn paint_evidence_bar(p: &egui::Painter, rect: egui::Rect, frac: f32, col: egui::Color32) {
    let mut x = rect.left();
    while x < rect.right() {
        p.vline(x + 0.5, rect.y_range(), egui::Stroke::new(1.0_f32, P_PHOSPHOR.gamma_multiply(0.22)));
        x += 4.0;
    }
    let end = rect.left() + rect.width() * frac.clamp(0.0, 1.0);
    let mut x = rect.left();
    while x < end {
        p.rect_filled(egui::Rect::from_min_max(egui::pos2(x, rect.top()),
            egui::pos2((x + 2.4).min(end), rect.bottom())), 0.0, col);
        x += 4.0;
    }
}

/// The wordmark: VT323 in bright gold with the red/cyan fringe.
pub fn paint_wordmark(p: &egui::Painter, pos: egui::Pos2, size: f32, text: &str) -> egui::Rect {
    let g = spaced(p, text, display(size), COLOR_GOLD_BRIGHT, size * 0.04);
    let r = egui::Rect::from_min_size(pos, g.size());
    p.galley_with_override_text_color(pos - egui::vec2(1.0, 0.0), g.clone(), P_FRINGE_RED);
    p.galley_with_override_text_color(pos + egui::vec2(1.0, 0.0), g.clone(), P_FRINGE_CYAN);
    p.galley(pos, g, COLOR_GOLD_BRIGHT);
    r
}

/// A flat tab with a glowing gold underline on the active tab and an optional
/// count badge. Used for every tab row so they share one look.
pub fn tab_button(ui: &mut egui::Ui, selected: bool, label: &str,
                  badge: Option<(String, egui::Color32)>) -> egui::Response {
    tab_button_h(ui, selected, label, badge, TAB_H)
}

/// `tab_button` at a given height (the top bar uses its full height).
/// A badge drawn in `SEV_CRITICAL` / `SEV_HIGH` reads hot (orange fill).
pub fn tab_button_h(ui: &mut egui::Ui, selected: bool, label: &str,
                    badge: Option<(String, egui::Color32)>, h: f32) -> egui::Response {
    let galley = spaced(ui.painter(), &label.to_uppercase(), strong(FS_SM - 0.5), COLOR_TEXT_2, 0.7);
    let bw = badge.as_ref().map_or(0.0, |(t, _)| {
        (ui.painter().layout_no_wrap(t.clone(), strong(FS_XS - 1.0), COLOR_TEXT).size().x + 10.0).max(18.0) + 8.0
    });
    let pad_x = 10.0;
    let size = egui::vec2(galley.size().x + bw + pad_x * 2.0, h);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let hovered = resp.hovered();
        let tc = if selected { COLOR_GOLD_BRIGHT } else if hovered { COLOR_TEXT } else { COLOR_TEXT_2 };
        let pos = egui::pos2(rect.left() + pad_x, rect.center().y - galley.size().y / 2.0);
        p.galley_with_override_text_color(pos, galley.clone(), tc);
        if let Some((t, c)) = badge.as_ref() {
            let hot = *c == SEV_CRITICAL || *c == SEV_HIGH;
            paint_badge(p, egui::pos2(pos.x + galley.size().x + 8.0, rect.center().y), t, hot);
        }
        if selected {
            // One thin underline (the 6 px glow under it is gone).
            let y = rect.bottom() - 1.0;
            p.hline(rect.left() + pad_x..=rect.right() - pad_x, y, egui::Stroke::new(1.5_f32, P_PHOSPHOR));
        }
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand)
}

/// Dim hint text for `TextEdit::hint_text` (the default hint otherwise picks
/// up `override_text_color` and reads like real input).
pub fn hint(text: &str) -> egui::RichText {
    egui::RichText::new(text).monospace().size(FS_SM).color(COLOR_TEXT_DIM.gamma_multiply(0.85))
}

// ── Helpers ────────────────────────────────────────────────────────

use crate::core::models::Classification;

/// Return the accent colour for a classification.
pub fn classification_color(cls: Classification) -> egui::Color32 {
    match cls {
        Classification::Friend  => COLOR_FRIEND,
        Classification::Foe     => COLOR_FOE,
        Classification::Unknown => COLOR_UNKNOWN,
    }
}

/// The verdict shape for a classification (ROUTINE when explained).
pub fn classification_mark(cls: Classification, routine: bool) -> Mark {
    match cls {
        Classification::Friend => Mark::Friend,
        Classification::Foe => Mark::Foe,
        Classification::Unknown if routine => Mark::Routine,
        Classification::Unknown => Mark::Unknown,
    }
}

/// Return the row background colour for a classification (even/odd row).
pub fn classification_bg(cls: Classification, alt: bool) -> egui::Color32 {
    match (cls, alt) {
        (Classification::Friend,  false) => COLOR_FRIEND_BG,
        (Classification::Friend,  true)  => COLOR_FRIEND_BG_ALT,
        (Classification::Foe,     false) => COLOR_FOE_BG,
        (Classification::Foe,     true)  => COLOR_FOE_BG_ALT,
        (Classification::Unknown, false) => COLOR_UNKNOWN_BG,
        (Classification::Unknown, true)  => COLOR_UNKNOWN_BG_ALT,
    }
}

/// Return a color for a TCP connection state.
/// Each state has a distinct hue for at-a-glance readability.
pub fn state_color(state: &str) -> egui::Color32 {
    match state {
        "ESTABLISHED" => EVIDENCE_POS,                           // phosphor green
        "LISTEN"      => COLOR_LISTEN,                           // quiet cyan
        "SYN_SENT"    => egui::Color32::from_rgb(240, 175,  60),  // orange
        "SYN_RECV"    => egui::Color32::from_rgb(220, 200,  70),  // yellow-amber
        "TIME_WAIT"   => egui::Color32::from_rgb(190, 155,  50),  // amber-dim
        "FIN_WAIT_1" | "FIN_WAIT_2" | "FIN_WAIT"
                      => egui::Color32::from_rgb(165, 125,  60),  // muted orange
        "CLOSE_WAIT"  => egui::Color32::from_rgb(225, 155,  25),  // clear amber
        "CLOSING"     => egui::Color32::from_rgb(130, 105,  60),  // dim amber
        "LAST_ACK"    => egui::Color32::from_rgb(105,  85,  55),  // dimmer
        "CLOSED"      => egui::Color32::from_rgb(100,  96,  84),  // dim
        _             => COLOR_TEXT_DIM,
    }
}

/// Configure egui visuals and fonts for the phosphor plate.
pub fn apply_crt_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();

    visuals.override_text_color = Some(COLOR_TEXT);
    visuals.panel_fill = COLOR_BG;
    visuals.window_fill = COLOR_PANEL;
    visuals.extreme_bg_color = COLOR_BG;
    visuals.faint_bg_color = COLOR_BG_ALT;
    visuals.window_rounding = egui::Rounding::same(4.0);
    visuals.menu_rounding = egui::Rounding::same(4.0);
    visuals.window_shadow = egui::epaint::Shadow { offset: egui::vec2(0.0, 12.0), blur: 32.0, spread: 0.0,
        color: egui::Color32::from_black_alpha(150) };
    visuals.popup_shadow = egui::epaint::Shadow { offset: egui::vec2(0.0, 8.0), blur: 20.0, spread: 0.0,
        color: egui::Color32::from_black_alpha(140) };

    let r = egui::Rounding::same(4.0);
    let w = &mut visuals.widgets;
    for (st, fill, edge, fg) in [
        (&mut w.noninteractive, COLOR_PANEL, COLOR_HAIR, COLOR_TEXT_DIM),
        (&mut w.inactive, COLOR_PANEL, COLOR_HAIR_2, COLOR_TEXT),
        (&mut w.hovered, COLOR_PANEL_3, P_PHOSPHOR, COLOR_GOLD_BRIGHT),
        (&mut w.active, COLOR_PANEL_3, COLOR_GOLD_BRIGHT, COLOR_GOLD_BRIGHT),
        (&mut w.open, COLOR_PANEL_2, P_PHOSPHOR, COLOR_GOLD_BRIGHT),
    ] {
        st.bg_fill = fill;
        st.weak_bg_fill = fill;
        st.bg_stroke = egui::Stroke::new(1.0_f32, edge);
        st.fg_stroke = egui::Stroke::new(1.0_f32, fg);
        st.rounding = r;
    }

    visuals.selection.bg_fill = COLOR_SELECTION;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, P_PHOSPHOR);
    visuals.hyperlink_color = COLOR_GOLD_BRIGHT;
    visuals.window_stroke = egui::Stroke::new(1.0_f32, COLOR_HAIR_2);
    // Separators and frames egui draws itself follow the quiet hairline.
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, COLOR_HAIR);

    ctx.set_visuals(visuals);

    ctx.style_mut(|s| {
        s.spacing.button_padding = egui::vec2(8.0, 3.0);
        s.spacing.interact_size.y = 22.0;
        s.spacing.item_spacing = egui::vec2(8.0, 4.0);
        // Popups and tooltips keep 8 px at the sides; board menu rows paint
        // past it (`MENU_PAD`) so they still run edge to edge.
        s.spacing.menu_margin = egui::Margin::symmetric(MENU_PAD, 6.0);
        s.text_styles.insert(egui::TextStyle::Body, mono(FS_MD));
        s.text_styles.insert(egui::TextStyle::Monospace, mono(FS_MD));
        s.text_styles.insert(egui::TextStyle::Button, mono(FS_SM));
        s.text_styles.insert(egui::TextStyle::Small, mono(FS_XS));
        s.text_styles.insert(egui::TextStyle::Heading, strong(FS_LG));
    });

    // JetBrains Mono for the UI (regular + medium), VT323 for display. Both
    // SIL OFL 1.1 and embedded (no network). egui's own fonts stay behind
    // them as glyph fallbacks.
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("jbm".into(),
        egui::FontData::from_static(include_bytes!("../../assets/JetBrainsMono-Regular.ttf")));
    fonts.font_data.insert("jbm-md".into(),
        egui::FontData::from_static(include_bytes!("../../assets/JetBrainsMono-Medium.ttf")));
    fonts.font_data.insert("vt323".into(),
        egui::FontData::from_static(include_bytes!("../../assets/VT323-Regular.ttf")));

    let mut base = fonts.families.get(&egui::FontFamily::Monospace).cloned().unwrap_or_default();
    base.insert(0, "jbm".into());
    fonts.families.insert(egui::FontFamily::Monospace, base.clone());
    fonts.families.insert(egui::FontFamily::Proportional, base.clone());
    let mut strong_f = base.clone();
    strong_f.insert(0, "jbm-md".into());
    fonts.families.insert(egui::FontFamily::Name(FAMILY_STRONG.into()), strong_f);
    let mut disp = base;
    disp.insert(0, "vt323".into());
    fonts.families.insert(egui::FontFamily::Name(FAMILY_DISPLAY.into()), disp);

    ctx.set_fonts(fonts);
}
