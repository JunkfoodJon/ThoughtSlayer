//! CRT color palette and rendering helpers for ThoughtSlayer.
//!
//! Mirrors the Python ui/styles.py palette exactly.

use eframe::egui;

// ── Classification accent colours — desaturated, CRT-phosphor safe ─

pub const COLOR_FRIEND:  egui::Color32 = egui::Color32::from_rgb(200, 255, 200);
pub const COLOR_FOE:     egui::Color32 = egui::Color32::from_rgb(255, 180, 180);
pub const COLOR_UNKNOWN: egui::Color32 = egui::Color32::from_rgb(220, 210, 150);

/// ROUTINE — explained by the evidence (INTELLIGENCE_BATCH2 C2). A quiet,
/// desaturated phosphor: calmer than UNKNOWN's gold, and deliberately NOT
/// FRIEND green — it is an explanation, not a trust mark.
pub const COLOR_ROUTINE:        egui::Color32 = egui::Color32::from_rgb(150, 144, 118);
pub const COLOR_ROUTINE_BG:     egui::Color32 = egui::Color32::from_rgb(12, 12, 9);
pub const COLOR_ROUTINE_BG_ALT: egui::Color32 = egui::Color32::from_rgb(17, 16, 12);
pub const COLOR_ROUTINE_PILL:   egui::Color32 = egui::Color32::from_rgb(28, 27, 20);

/// FROZEN (FREEZE, INTELLIGENCE_BATCH2 A1): an ice-phosphor cyan — a state the
/// user put a program in, distinct from every verdict colour.
pub const COLOR_FROZEN:    egui::Color32 = egui::Color32::from_rgb(140, 210, 235);
pub const COLOR_FROZEN_BG: egui::Color32 = egui::Color32::from_rgb(14, 34, 42);

/// Grouped MONITOR: a program's header band, its rules and the tree line
/// tying its connections to it.
pub const COLOR_GROUP_BG:   egui::Color32 = egui::Color32::from_rgb(24, 21, 11);
pub const COLOR_GROUP_RULE: egui::Color32 = egui::Color32::from_rgb(64, 57, 31);
pub const COLOR_TREE:       egui::Color32 = egui::Color32::from_rgb(78, 70, 40);
/// The Windows service a process runs ("SSDP Discovery") — secondary text.
pub const COLOR_SERVICE:    egui::Color32 = egui::Color32::from_rgb(168, 150, 98);
/// Open ports with no conversation — the LISTEN state hue, quietened.
pub const COLOR_LISTEN:      egui::Color32 = egui::Color32::from_rgb(110, 170, 190);
pub const COLOR_LISTEN_PILL: egui::Color32 = egui::Color32::from_rgb(14, 30, 36);
/// Inbound on the map (U5): a conversation someone else opened. A violet
/// phosphor — distinct from every verdict, state and reach colour.
pub const COLOR_INBOUND:     egui::Color32 = egui::Color32::from_rgb(190, 140, 240);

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
        Infra::Cdn | Infra::Cloud | Infra::Education => (egui::Color32::from_rgb(140, 138, 120), egui::Color32::from_rgb(24, 23, 18)),
        Infra::Hosting => (egui::Color32::from_rgb(225, 175, 95), egui::Color32::from_rgb(46, 34, 14)),
        Infra::Home | Infra::Mobile => (egui::Color32::from_rgb(215, 150, 110), egui::Color32::from_rgb(44, 28, 18)),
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
pub const EVIDENCE_POS: egui::Color32 = egui::Color32::from_rgb(120, 196, 128);
pub const EVIDENCE_NEG: egui::Color32 = egui::Color32::from_rgb(232, 112, 90);

// ── Row background tints ───────────────────────────────────────────

// Tints increased for instant spatial scanning — still dark/desaturated, CRT-safe
pub const COLOR_FRIEND_BG:      egui::Color32 = egui::Color32::from_rgb(10, 30, 12);
pub const COLOR_FOE_BG:         egui::Color32 = egui::Color32::from_rgb(38, 10, 10);
pub const COLOR_UNKNOWN_BG:     egui::Color32 = egui::Color32::from_rgb(20, 18,  7);
pub const COLOR_FRIEND_BG_ALT:  egui::Color32 = egui::Color32::from_rgb(15, 44, 18);
pub const COLOR_FOE_BG_ALT:     egui::Color32 = egui::Color32::from_rgb(52, 16, 16);
pub const COLOR_UNKNOWN_BG_ALT: egui::Color32 = egui::Color32::from_rgb(30, 27, 13);

// ── General palette ────────────────────────────────────────────────

pub const COLOR_TEXT:      egui::Color32 = egui::Color32::from_rgb(200, 200, 200);
pub const COLOR_TEXT_DIM:  egui::Color32 = egui::Color32::from_rgb(90,  90,  90);
pub const COLOR_BG:        egui::Color32 = egui::Color32::from_rgb(0,   0,   0);
pub const COLOR_BG_ALT:    egui::Color32 = egui::Color32::from_rgb(10,  10,  10);
#[allow(dead_code)] // palette constant, kept for completeness
pub const COLOR_HEADER:    egui::Color32 = egui::Color32::from_rgb(16,  16,  16);
pub const COLOR_BORDER:    egui::Color32 = egui::Color32::from_rgb(45,  45,  45);
pub const COLOR_SELECTION: egui::Color32 = egui::Color32::from_rgb(50,  45,  25);

// ── CRT effect colours ────────────────────────────────────────────

pub const P_PHOSPHOR:   egui::Color32 = egui::Color32::from_rgb(220, 190, 90);
pub const P_SCAN_ALPHA: u8 = 28;
#[allow(dead_code)] // palette constant, kept for completeness
pub const P_VIGN_ALPHA: u8 = 130;

// ── Hazard / industrial colours ────────────────────────────────────

pub const HAZARD_YELLOW: egui::Color32 = egui::Color32::from_rgb(195, 165, 45);
#[allow(dead_code)] // palette constant, kept for completeness
pub const HAZARD_DARK:   egui::Color32 = egui::Color32::from_rgb(30, 25, 12);
pub const COLOR_GOLD:       egui::Color32 = egui::Color32::from_rgb(200, 170, 60);
#[allow(dead_code)] // palette constant, kept for completeness
pub const COLOR_GOLD_DIM:   egui::Color32 = egui::Color32::from_rgb(100, 85, 35);
pub const COLOR_GOLD_BRIGHT: egui::Color32 = egui::Color32::from_rgb(240, 210, 100);

// ── Severity ───────────────────────────────────────────────────────
// One ranking palette for incidents, the Field Guide and anything else that
// says how serious something is (these were ad-hoc literals in the INCIDENTS tab).
pub const SEV_MEDIUM:   egui::Color32 = egui::Color32::from_rgb(255, 210, 90);
pub const SEV_HIGH:     egui::Color32 = egui::Color32::from_rgb(255, 140, 60);
pub const SEV_CRITICAL: egui::Color32 = egui::Color32::from_rgb(255, 60, 60);

// ── Title bar ──────────────────────────────────────────────────────

pub const TITLE_BAR_HEIGHT: f32 = 70.0;

// ── Type scale ─────────────────────────────────────────────────────
// One shared scale so grids, tabs and overlays read as a single system.
// Nothing user-facing should go below `FS_XS` — 7–8 px monospace is
// unreadable at 100% DPI (the old map/graph overlays used 7.0–8.5).

pub const FS_XS: f32 = 9.0;   // captions, hints, legends
pub const FS_SM: f32 = 10.0;  // secondary labels, tab labels, grid headers
pub const FS_MD: f32 = 11.5;  // grid body text
pub const FS_LG: f32 = 13.0;  // emphasized values
/// One answer per screen: the dashboard verdict, the safety check's answer.
pub const FS_HERO: f32 = 21.0;

/// Faint separator between grid rows / sections.
pub const COLOR_RULE: egui::Color32 = egui::Color32::from_rgb(28, 26, 18);

/// A flat tab button with a gold underline on the active tab and an optional
/// count badge. Used for the top-level view switch and the bottom tab strip so
/// every tab row in the app shares one look.
pub fn tab_button(ui: &mut egui::Ui, selected: bool, label: &str,
                  badge: Option<(String, egui::Color32)>) -> egui::Response {
    let font = egui::FontId::monospace(FS_SM + 0.5);
    let badge_font = egui::FontId::monospace(FS_XS);
    let text_col = if selected { COLOR_GOLD_BRIGHT } else { egui::Color32::from_rgb(150, 145, 125) };
    let galley = ui.painter().layout_no_wrap(label.to_string(), font, text_col);
    let badge_galley = badge.as_ref().map(|(t, c)| {
        ui.painter().layout_no_wrap(t.clone(), badge_font.clone(), *c)
    });
    let pad_x = 10.0;
    let badge_w = badge_galley.as_ref().map_or(0.0, |g| g.size().x + 10.0);
    let size = egui::vec2(galley.size().x + badge_w + pad_x * 2.0, 24.0);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let hovered = resp.hovered();
        if selected {
            p.rect_filled(rect, egui::Rounding { nw: 3.0, ne: 3.0, sw: 0.0, se: 0.0 },
                egui::Color32::from_rgb(24, 21, 11));
        } else if hovered {
            p.rect_filled(rect, egui::Rounding { nw: 3.0, ne: 3.0, sw: 0.0, se: 0.0 },
                egui::Color32::from_rgb(16, 15, 10));
        }
        let text_col = if hovered && !selected { COLOR_TEXT } else { text_col };
        let ty = rect.center().y - galley.size().y / 2.0 - 1.0;
        p.galley_with_override_text_color(egui::pos2(rect.left() + pad_x, ty), galley.clone(), text_col);
        if let (Some(bg), Some((_, bc))) = (badge_galley, badge.as_ref()) {
            let bx = rect.left() + pad_x + galley.size().x + 6.0;
            let brect = egui::Rect::from_min_size(
                egui::pos2(bx, rect.center().y - bg.size().y / 2.0 - 2.0),
                egui::vec2(bg.size().x + 6.0, bg.size().y + 2.0));
            p.rect_filled(brect, 6.0,
                egui::Color32::from_rgba_unmultiplied(bc.r(), bc.g(), bc.b(), 28));
            p.galley(egui::pos2(brect.left() + 3.0, brect.top() + 1.0), bg, *bc);
        }
        let (uy, ucol, uw): (f32, egui::Color32, f32) = if selected {
            (rect.bottom() - 1.0, COLOR_GOLD_BRIGHT, 2.0_f32)
        } else if hovered {
            (rect.bottom() - 1.0, egui::Color32::from_rgb(90, 80, 45), 1.0)
        } else {
            (rect.bottom() - 1.0, egui::Color32::TRANSPARENT, 0.0)
        };
        if uw > 0.0 {
            p.hline(rect.left() + 2.0..=rect.right() - 2.0, uy, egui::Stroke::new(uw, ucol));
        }
    }
    resp
}

/// Dim hint text for `TextEdit::hint_text` (the default hint otherwise picks
/// up `override_text_color` and reads like real input).
pub fn hint(text: &str) -> egui::RichText {
    egui::RichText::new(text).monospace().size(FS_SM).color(egui::Color32::from_rgb(70, 68, 58))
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
        "ESTABLISHED" => egui::Color32::from_rgb( 80, 225,  80),  // bright green
        "LISTEN"      => egui::Color32::from_rgb( 80, 205, 245),  // bright cyan
        "SYN_SENT"    => egui::Color32::from_rgb(240, 175,  60),  // orange
        "SYN_RECV"    => egui::Color32::from_rgb(220, 200,  70),  // yellow-amber
        "TIME_WAIT"   => egui::Color32::from_rgb(190, 155,  50),  // amber-dim
        "FIN_WAIT_1" | "FIN_WAIT_2" | "FIN_WAIT"
                      => egui::Color32::from_rgb(165, 125,  60),  // muted orange
        "CLOSE_WAIT"  => egui::Color32::from_rgb(225, 155,  25),  // clear amber
        "CLOSING"     => egui::Color32::from_rgb(130, 105,  60),  // dim amber
        "LAST_ACK"    => egui::Color32::from_rgb(105,  85,  55),  // dimmer
        "CLOSED"      => egui::Color32::from_rgb( 70,  70,  70),  // dim grey
        _             => COLOR_TEXT_DIM,
    }
}

/// Configure egui visuals for the CRT dark theme.
pub fn apply_crt_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();

    visuals.override_text_color = Some(COLOR_TEXT);
    visuals.panel_fill = COLOR_BG;
    visuals.window_fill = COLOR_BG;
    visuals.extreme_bg_color = COLOR_BG;
    visuals.faint_bg_color = COLOR_BG_ALT;

    visuals.widgets.noninteractive.bg_fill = egui::Color32::from_rgb(12, 12, 12);
    visuals.widgets.noninteractive.fg_stroke = egui::Stroke::new(1.0_f32, COLOR_TEXT_DIM);
    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(12, 12, 12);
    visuals.widgets.inactive.fg_stroke = egui::Stroke::new(1.0_f32, COLOR_TEXT);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(28, 25, 15);
    visuals.widgets.hovered.fg_stroke = egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(210, 190, 120));
    visuals.widgets.active.bg_fill = egui::Color32::from_rgb(30, 27, 14);
    visuals.widgets.active.fg_stroke = egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(230, 210, 130));

    visuals.selection.bg_fill = COLOR_SELECTION;
    visuals.selection.stroke = egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(200, 175, 80));

    visuals.window_stroke = egui::Stroke::new(1.0_f32, COLOR_BORDER);

    ctx.set_visuals(visuals);

    // Use monospace font as default — just prioritize egui's built-in monospace family
    // for proportional too, giving the whole UI a terminal feel.
    let mut fonts = egui::FontDefinitions::default();

    // Set proportional family to prefer monospace font
    if let Some(mono_fonts) = fonts.families.get(&egui::FontFamily::Monospace).cloned() {
        fonts.families.insert(egui::FontFamily::Proportional, mono_fonts);
    }

    ctx.set_fonts(fonts);
}
