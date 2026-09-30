//! ACTIONS page — the Action Center (see → understand → **act**).
//!
//! NEEDS YOU: every case, most serious first; select one to read it in plain
//! words (Field Guide), see the evidence and the program, and act. Actions that
//! can't be undone, change the machine's exposure or use the network ask
//! first. TOOLS: manual actions that don't start from a case. HISTORY: every
//! action taken, with undo where one exists.

use eframe::egui;

use crate::core::action_center::{self, Action, Case, CaseSource, History, Risk};
use crate::core::field_guide::{self, Place};
use crate::ui::field_guide::concern_color;
use crate::ui::theme;

/// Requests the app carries out after rendering.
pub enum AcRequest {
    Run(Action),
    Undo(u64),
    /// Run IS MY COMPUTER OK? (U1).
    Check,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab { Queue, Tools, History, Check }

/// What the page needs to know about the app this frame.
pub struct AcContext<'a> {
    pub cases:        &'a [Case],
    /// Reviewed cases currently hidden.
    pub hidden:       usize,
    pub history:      &'a History,
    pub elevated:     bool,
    pub deception_on: bool,
    pub updating:     bool,
    /// The GeoIP database in use (name · date · where from · credit), and
    /// whether an update is running.
    pub geoip:        &'a str,
    pub geo_updating: bool,
    /// Hostname (reverse-DNS) lookups: on/off, and the status line with the
    /// count of lookups actually sent.
    pub hostnames_on: bool,
    pub hostnames:    &'a str,
    /// Blast radius of the action awaiting confirmation (A3), from local data.
    pub impact:       &'a [String],
    /// A6: shapes dismissed often enough to offer a rule, and the live rules.
    pub suggestions:  &'a [crate::core::tuning::Suggestion],
    pub rules:        &'a [crate::core::tuning::TuneRule],
    /// U2: the selected case's history (oldest first).
    pub timeline:     &'a [action_center::TimelineEvent],
    /// U3: what happens to the selected case if you do nothing (None = nothing measurable).
    pub consequence:  Option<&'a str>,
    /// U4: the selected frozen program's thaw clock.
    pub freeze:       Option<&'a FreezeClock>,
}

/// U4: when a frozen program thaws itself.
#[derive(Debug, Clone)]
pub struct FreezeClock {
    pub pid:   u32,
    pub name:  String,
    pub since: f64,
    pub until: Option<f64>,
}

pub struct ActionCenterView {
    tab:       Tab,
    selected:  Option<String>,
    confirm:   Option<Action>,
    tool_ip:   String,
    /// Feedback line for the last action.
    pub note:  Option<(String, bool)>,
    /// Visual-preview hook: open the selected case's first ask-first action.
    pub preview_confirm: bool,
    /// The last safety check (U1) and when it was shown (egui seconds).
    check:     Option<(crate::core::safety_check::Report, f64)>,
}

impl Default for ActionCenterView {
    fn default() -> Self { Self::new() }
}

fn needs_admin(a: &Action) -> bool {
    matches!(a, Action::BlockIp(_) | Action::UnblockIp(_) | Action::Kick(_))
        || matches!(a, Action::RemoveStartup(e) if e.loc.machine_wide())
}

/// Small risk tag beside the recommended action.
fn risk_chip(ui: &mut egui::Ui, r: Risk) {
    let (t, c) = match r {
        Risk::Safe => ("SAFE", theme::COLOR_TEXT_DIM),
        Risk::Undoable => ("UNDOABLE", theme::EVIDENCE_POS),
        Risk::Confirm => ("ASKS FIRST", theme::SEV_MEDIUM),
    };
    ui.label(egui::RichText::new(format!(" {} ", t)).monospace().size(theme::FS_XS).color(c)
        .background_color(egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 28)));
}

fn risk_words(r: Risk) -> &'static str {
    match r {
        Risk::Safe => "Safe: it only looks or copies.",
        Risk::Undoable => "Undoable from HISTORY.",
        Risk::Confirm => "Asks first: it can't be undone, changes how your machine looks on the network, or uses the internet.",
    }
}

fn source_label(c: &Case) -> String {
    match c.source {
        CaseSource::Connection => format!("flagged connection \u{00B7} {} live", c.count),
        CaseSource::Incident   => format!("incident \u{00B7} {} step{}", c.count, if c.count == 1 { "" } else { "s" }),
        CaseSource::Alert      => if c.count > 1 { format!("detection \u{00B7} {}\u{00D7}", c.count) } else { "detection".to_string() },
        CaseSource::System     => "setup".to_string(),
        CaseSource::Frozen     => "frozen by you".to_string(),
        CaseSource::Probation  => "new program \u{00B7} first 10 min".to_string(),
    }
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.add_space(8.0);
    ui.label(egui::RichText::new(title).monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
}

impl ActionCenterView {
    pub fn new() -> Self {
        Self { tab: Tab::Queue, selected: None, confirm: None, tool_ip: String::new(), note: None, preview_confirm: false, check: None }
    }

    /// The action waiting for YES (the app computes its blast radius).
    pub fn pending_confirm(&self) -> Option<&Action> { self.confirm.as_ref() }

    /// The case open on NEEDS YOU (the app gathers its timeline and clock).
    pub fn selected_case(&self) -> Option<&str> {
        if self.tab == Tab::Queue { self.selected.as_deref() } else { None }
    }

    /// Open NEEDS YOU on a specific case (e.g. from the INCIDENTS tab).
    pub fn select(&mut self, case_id: impl Into<String>) {
        self.tab = Tab::Queue;
        self.selected = Some(case_id.into());
        self.confirm = None;
    }

    pub fn show(&mut self, ui: &mut egui::Ui, cx: &AcContext) -> Vec<AcRequest> {
        let mut out = Vec::new();

        // ── Top bar ──────────────────────────────────────────────
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new("ACTION CENTER").monospace().size(theme::FS_LG).color(theme::P_PHOSPHOR).strong());
            ui.label(egui::RichText::new("what needs you, and what you can do about it")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            ui.add_space(12.0);
            ui.spacing_mut().item_spacing.x = 2.0;
            let urgent = cx.cases.iter().filter(|c| c.concern >= field_guide::Concern::High).count();
            let badge_col = if urgent > 0 { theme::SEV_CRITICAL } else { theme::COLOR_TEXT_DIM };
            for (t, label, badge) in [
                (Tab::Queue, "NEEDS YOU", Some((cx.cases.len().to_string(), badge_col))),
                (Tab::Tools, "TOOLS", None),
                (Tab::History, "HISTORY", Some((cx.history.len().to_string(), theme::COLOR_TEXT_DIM))),
            ] {
                if theme::tab_button(ui, self.tab == t, label, badge).clicked() {
                    self.tab = t;
                    self.confirm = None;
                }
            }
            // The last check stays one click away.
            if self.check.is_some() && theme::tab_button(ui, self.tab == Tab::Check, "CHECK", None).clicked() {
                self.tab = Tab::Check;
                self.confirm = None;
            }
            ui.add_space(10.0);
            if ui.add(egui::Button::new(egui::RichText::new("IS MY COMPUTER OK?").monospace().strong().size(theme::FS_SM)
                .color(theme::HAZARD_DARK)).fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 20.0)))
                .on_hover_text("One answer and five plain lines: threats, what ThoughtSlayer can see, what changed since your last check, open doors, and remote control. Reads what's already known \u{2014} nothing is scanned or sent.")
                .clicked()
            {
                out.push(AcRequest::Check);
            }
            if let Some((note, ok)) = &self.note {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(note).monospace().size(theme::FS_XS)
                        .color(if *ok { theme::COLOR_FRIEND } else { theme::SEV_HIGH }));
                });
            }
        });
        ui.separator();

        match self.tab {
            Tab::Queue   => self.show_queue(ui, cx, &mut out),
            Tab::Tools   => self.show_tools(ui, cx, &mut out),
            Tab::History => self.show_history(ui, cx, &mut out),
            Tab::Check   => self.show_check(ui, &mut out),
        }
        out
    }

    /// Open TOOLS (the preview harness; a person clicks the tab).
    pub fn show_tools_tab(&mut self) { self.tab = Tab::Tools; }

    // ── IS MY COMPUTER OK? (U1) ─────────────────────────────────

    /// Show a fresh safety-check report (the sweep plays from `shown_at`,
    /// egui seconds).
    pub fn set_check(&mut self, r: crate::core::safety_check::Report, shown_at: f64) {
        self.check = Some((r, shown_at));
        self.tab = Tab::Check;
        self.confirm = None;
    }

    fn show_check(&mut self, ui: &mut egui::Ui, out: &mut Vec<AcRequest>) {
        use crate::core::safety_check::Go;
        let Some((r, shown)) = self.check.clone() else {
            ui.label(egui::RichText::new("Press IS MY COMPUTER OK? for a check.").monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            return;
        };
        let t = ui.input(|i| i.time);
        // One phosphor sweep while the report appears (≤ 1.2 s), then static.
        let progress = (((t - shown) / 1.2) as f32).clamp(0.0, 1.0);
        if progress < 1.0 { ui.ctx().request_repaint(); }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let color = theme::check_answer(r.answer);
        let mut go: Option<Go> = None;
        let frame = egui::Frame::default().fill(theme::COLOR_BG_ALT)
            .stroke(egui::Stroke::new(1.0_f32, theme::COLOR_BORDER))
            .inner_margin(egui::Margin { left: 16.0, right: 14.0, top: 10.0, bottom: 12.0 });
        let resp = frame.show(ui, |ui| {
            ui.set_width(ui.available_width().min(980.0));
            ui.label(egui::RichText::new("IS MY COMPUTER OK?").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
            ui.label(egui::RichText::new(r.answer.word()).monospace().strong().size(theme::FS_HERO).color(color));
            ui.label(egui::RichText::new(&r.headline).monospace().size(theme::FS_MD).color(theme::COLOR_TEXT));
            let age = (now - r.at).max(0.0);
            let when = crate::core::safety_check::when(r.at, now);
            let since = r.since.map(|s| format!(" \u{00B7} compared with your last check ({})", crate::core::safety_check::when(s, now)))
                .unwrap_or_else(|| " \u{00B7} first check \u{2014} changes are counted from today".to_string());
            let stale = if age >= 120.0 { format!(" \u{00B7} {} ago", crate::utils::net::format_duration(age)) } else { String::new() };
            ui.label(egui::RichText::new(format!("checked {}{}{}", when, stale, since)).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            ui.add_space(8.0);
            let n = r.lines.len().max(1) as f32;
            for (i, l) in r.lines.iter().enumerate() {
                // Each line surfaces as the sweep passes it.
                let a = ((progress * (n + 1.0) - i as f32 - 0.6) / 0.6).clamp(0.0, 1.0);
                if a <= 0.0 { ui.add_space(22.0); continue; }
                let (glyph, mc) = theme::check_mark(l.mark);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    // Fixed glyph column: ✔ is wider than ▲ / ● in this font.
                    ui.allocate_ui_with_layout(egui::vec2(16.0, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.set_min_width(16.0);
                        ui.label(egui::RichText::new(glyph).monospace().size(theme::FS_LG).color(mc.gamma_multiply(a)));
                    });
                    ui.allocate_ui_with_layout(egui::vec2(96.0, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        ui.set_min_width(96.0);
                        ui.label(egui::RichText::new(l.topic).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD.gamma_multiply(a)));
                    });
                    if a >= 1.0 {
                        if let Some(id) = crate::ui::field_guide::glossary_text(ui, &l.text, theme::FS_MD, theme::COLOR_TEXT, None) {
                            out.push(AcRequest::Run(Action::Explain(id)));
                        }
                    } else {
                        ui.add(egui::Label::new(egui::RichText::new(&l.text).monospace().size(theme::FS_MD)
                            .color(theme::COLOR_TEXT.gamma_multiply(a))).wrap());
                    }
                });
                if let Some(g) = l.go.filter(|_| a >= 1.0) {
                    let label = match g {
                        Go::Queue => "open NEEDS YOU \u{2192}",
                        Go::Exposure => "open EXPOSURE \u{2192}",
                        Go::NewToday => "see NEW TODAY \u{2192}",
                        Go::RestartAdmin => "restart as Administrator \u{2192}",
                        Go::UpdateLists => "update the threat lists \u{2192}",
                    };
                    ui.horizontal(|ui| {
                        ui.add_space(118.0);
                        if ui.small_button(egui::RichText::new(label).monospace().size(theme::FS_XS)).clicked() { go = Some(g); }
                    });
                }
                ui.add_space(4.0);
            }
            ui.add_space(6.0);
            if ui.add(egui::Button::new(egui::RichText::new("CHECK AGAIN").monospace().size(theme::FS_SM).color(theme::HAZARD_DARK))
                .fill(theme::HAZARD_YELLOW)).on_hover_text("Reads what ThoughtSlayer already knows \u{2014} nothing is scanned or sent.").clicked()
            {
                out.push(AcRequest::Check);
            }
        });
        // Left accent in the answer's colour, and the sweep line itself.
        let rect = resp.response.rect;
        let p = ui.painter();
        p.rect_filled(egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + 4.0, rect.bottom())), 0.0, color);
        if progress < 1.0 {
            let y = rect.top() + rect.height() * progress;
            p.line_segment([egui::pos2(rect.left() + 4.0, y), egui::pos2(rect.right(), y)],
                egui::Stroke::new(2.0_f32, theme::P_PHOSPHOR.gamma_multiply(1.0 - progress * 0.5)));
        }
        match go {
            Some(Go::Queue) => { self.tab = Tab::Queue; }
            Some(Go::RestartAdmin) => { self.select("sys|elevated"); }
            Some(Go::UpdateLists) => { self.tab = Tab::Tools; }
            Some(Go::Exposure) => out.push(AcRequest::Run(Action::GoTo(Place::Exposure))),
            Some(Go::NewToday) => out.push(AcRequest::Run(Action::GoTo(Place::Dashboard))),
            None => {}
        }
    }

    // ── NEEDS YOU ─────────────────────────────────────────────────

    fn show_queue(&mut self, ui: &mut egui::Ui, cx: &AcContext, out: &mut Vec<AcRequest>) {
        if cx.cases.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.label(egui::RichText::new("\u{2714} Nothing needs you right now.").monospace().size(theme::FS_LG + 2.0).color(theme::COLOR_FRIEND));
                ui.add_space(6.0);
                ui.label(egui::RichText::new("ThoughtSlayer keeps watching. Anything that needs a decision appears here \u{2014} with what it means and what you can do.")
                    .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                if cx.hidden > 0 {
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(format!("{} reviewed item{} hidden until something new happens (undo in HISTORY).",
                        cx.hidden, if cx.hidden == 1 { "" } else { "s" })).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                }
            });
            return;
        }
        // Keep a valid selection: the chosen case, else the most serious.
        if !self.selected.as_ref().map_or(false, |s| cx.cases.iter().any(|c| &c.id == s)) {
            self.selected = cx.cases.first().map(|c| c.id.clone());
            self.confirm = None;
        }
        if self.preview_confirm {
            if let Some(c) = self.selected.as_ref().and_then(|s| cx.cases.iter().find(|c| &c.id == s)) {
                self.confirm = action_center::actions_for(c).into_iter().find(|a| a.risk() == Risk::Confirm);
                self.preview_confirm = false;
            }
        }
        let avail = ui.available_size();
        let list_w = (avail.x * 0.34).clamp(260.0, 420.0);
        let mut pick: Option<String> = None;

        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(list_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(list_w);
                if cx.hidden > 0 {
                    ui.label(egui::RichText::new(format!("{} reviewed item{} hidden", cx.hidden, if cx.hidden == 1 { "" } else { "s" }))
                        .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                }
                egui::ScrollArea::vertical().id_source("ac_list").auto_shrink([false, false]).show(ui, |ui| {
                    for c in cx.cases {
                        let sel = self.selected.as_deref() == Some(c.id.as_str());
                        let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 36.0), egui::Sense::click());
                        let p = ui.painter();
                        if sel { p.rect_filled(rect, 3.0, theme::COLOR_SELECTION); }
                        else if resp.hovered() { p.rect_filled(rect, 3.0, theme::COLOR_RULE); }
                        let col = concern_color(c.concern);
                        p.rect_filled(egui::Rect::from_min_size(rect.min + egui::vec2(2.0, 5.0), egui::vec2(3.0, rect.height() - 10.0)), 1.0, col);
                        let top = egui::Rect::from_min_max(rect.min + egui::vec2(10.0, 3.0), egui::pos2(rect.right() - 4.0, rect.top() + 19.0));
                        crate::ui::grid::cell_text(p, top, &c.title, if sel { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT }, theme::FS_SM, false, false);
                        let bot = egui::Rect::from_min_max(egui::pos2(rect.left() + 10.0, rect.top() + 18.0), egui::pos2(rect.right() - 4.0, rect.bottom() - 2.0));
                        crate::ui::grid::cell_text(p, bot, &format!("{} \u{00B7} {}", c.concern.short(), source_label(c)),
                            theme::COLOR_TEXT_DIM, theme::FS_XS, false, false);
                        if resp.clicked() { pick = Some(c.id.clone()); }
                    }
                });
            });
            ui.separator();
            let Some(case) = self.selected.as_ref().and_then(|s| cx.cases.iter().find(|c| &c.id == s)) else { return };
            ui.vertical(|ui| egui::ScrollArea::vertical().id_source("ac_detail").auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width((ui.available_width() - 8.0).clamp(240.0, 860.0));
                self.case_detail(ui, cx, case, out);
            }));
        });
        if let Some(id) = pick {
            if self.selected.as_ref() != Some(&id) { self.confirm = None; }
            self.selected = Some(id);
        }
    }

    /// U2: the case's history as a thin strip (alerts, your actions,
    /// freeze/thaw), from first seen to now; hover shows the moment.
    fn timeline_strip(ui: &mut egui::Ui, events: &[action_center::TimelineEvent], now: f64) {
        use action_center::TimelineKind as K;
        if events.is_empty() { return; }
        let w = ui.available_width().min(620.0);
        let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 10.0), egui::Sense::hover());
        let t0 = events.first().map_or(now, |e| e.ts).min(now - 60.0);
        let span = (now - t0).max(1.0);
        let x_of = |ts: f64| rect.left() + ((ts - t0) / span).clamp(0.0, 1.0) as f32 * rect.width();
        let p = ui.painter();
        p.hline(rect.x_range(), rect.center().y, egui::Stroke::new(1.0_f32, theme::COLOR_RULE));
        for e in events {
            let x = x_of(e.ts);
            match e.kind {
                K::Alert(l) => {
                    let c = match l { 3 => theme::SEV_CRITICAL, 2 => theme::SEV_HIGH, 1 => theme::SEV_MEDIUM, _ => theme::COLOR_TEXT_DIM };
                    p.vline(x, rect.y_range(), egui::Stroke::new(2.0_f32, c));
                }
                K::Action => { p.add(egui::Shape::convex_polygon(vec![
                        egui::pos2(x, rect.top()), egui::pos2(x + 4.0, rect.center().y), egui::pos2(x, rect.bottom()), egui::pos2(x - 4.0, rect.center().y)],
                        theme::COLOR_GOLD, egui::Stroke::NONE)); }
                K::Frozen => { p.rect_filled(egui::Rect::from_center_size(egui::pos2(x, rect.center().y), egui::vec2(7.0, 7.0)), 1.0, theme::COLOR_FROZEN); }
                K::Thawed => { p.rect_stroke(egui::Rect::from_center_size(egui::pos2(x, rect.center().y), egui::vec2(7.0, 7.0)), 1.0,
                                             egui::Stroke::new(1.0_f32, theme::COLOR_FROZEN)); }
            }
        }
        ui.label(egui::RichText::new(format!("first {} \u{2192} now \u{00B7} {} event{}", crate::core::safety_check::when(t0.max(events[0].ts), now),
            events.len(), if events.len() == 1 { "" } else { "s" })).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
        if let Some(pos) = resp.hover_pos() {
            if let Some(e) = events.iter().min_by(|a, b| (x_of(a.ts) - pos.x).abs().partial_cmp(&(x_of(b.ts) - pos.x).abs()).unwrap_or(std::cmp::Ordering::Equal))
                .filter(|e| (x_of(e.ts) - pos.x).abs() <= 6.0)
            {
                resp.on_hover_text(format!("{} \u{00B7} {}", crate::core::safety_check::when(e.ts, now), e.text.chars().take(220).collect::<String>()));
            }
        }
    }

    /// U4: a frozen program's auto-thaw as a draining ring, with +30 min and
    /// thaw-now beside it. Repaints once a second only while it's on screen.
    fn thaw_ring(ui: &mut egui::Ui, t: &FreezeClock, out: &mut Vec<AcRequest>) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        ui.horizontal(|ui| {
            let (rect, _) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::hover());
            let p = ui.painter();
            let c = rect.center();
            let r = 12.0;
            p.circle_stroke(c, r, egui::Stroke::new(3.0_f32, theme::HAZARD_DARK));
            let (label, frac) = match t.until {
                Some(u) => {
                    let total = (u - t.since).max(1.0);
                    let left = (u - now).max(0.0);
                    let m = (left / 60.0).ceil() as u64;
                    (if m >= 90 { format!("{}h", (m as f64 / 60.0).round() as u64) } else { format!("{}m", m) }, (left / total).clamp(0.0, 1.0) as f32)
                }
                None => ("\u{221E}".to_string(), 1.0),
            };
            let steps = (48.0 * frac).ceil().max(2.0) as usize;
            let pts: Vec<egui::Pos2> = (0..=steps).map(|i| {
                let a = -std::f32::consts::FRAC_PI_2 + (i as f32 / steps as f32) * frac * std::f32::consts::TAU;
                c + egui::vec2(a.cos(), a.sin()) * r
            }).collect();
            if frac > 0.0 { p.add(egui::Shape::line(pts, egui::Stroke::new(3.0_f32, theme::HAZARD_YELLOW))); }
            p.text(c, egui::Align2::CENTER_CENTER, label, egui::FontId::monospace(theme::FS_XS), theme::COLOR_TEXT);
            ui.vertical(|ui| {
                ui.label(egui::RichText::new(match t.until {
                    Some(u) => format!("thaws by itself at {}", crate::core::safety_check::when(u, now)),
                    None => "stays paused until you thaw it".to_string(),
                }).monospace().size(theme::FS_SM).color(theme::COLOR_FROZEN));
                ui.horizontal(|ui| {
                    if t.until.is_some() && ui.small_button(egui::RichText::new("+30 min").monospace().size(theme::FS_XS))
                        .on_hover_text("Keep it paused half an hour longer (undo in HISTORY).").clicked()
                    {
                        out.push(AcRequest::Run(Action::ExtendFreeze { pid: t.pid, name: t.name.clone(), minutes: 30 }));
                    }
                    if ui.small_button(egui::RichText::new("thaw now").monospace().size(theme::FS_XS))
                        .on_hover_text("Let it run again and lift its network jail.").clicked()
                    {
                        out.push(AcRequest::Run(Action::Thaw { pid: t.pid, name: t.name.clone() }));
                    }
                });
            });
        });
        if t.until.is_some() { ui.ctx().request_repaint_after(std::time::Duration::from_secs(1)); }
    }

    fn case_detail(&mut self, ui: &mut egui::Ui, cx: &AcContext, case: &Case, out: &mut Vec<AcRequest>) {
        let entry = field_guide::get(case.guide);
        ui.label(egui::RichText::new(&case.title).monospace().size(theme::FS_LG + 1.0).color(theme::COLOR_GOLD_BRIGHT).strong());
        ui.horizontal_wrapped(|ui| {
            ui.label(egui::RichText::new(format!(" {} ", case.concern.short())).monospace().size(theme::FS_XS)
                .color(egui::Color32::from_rgb(10, 10, 8)).background_color(concern_color(case.concern)));
            ui.label(egui::RichText::new(format!("Should I worry? {}", case.concern.answer())).monospace()
                .size(theme::FS_SM).color(concern_color(case.concern)));
        });
        // U2 / U3 / U4 — only for the case the app gathered them for.
        if self.selected.as_deref() == Some(case.id.as_str()) {
            ui.add_space(3.0);
            Self::timeline_strip(ui, cx.timeline, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64());
            if let Some(c) = cx.consequence {
                ui.label(egui::RichText::new(format!("If you do nothing: {}", c)).monospace().size(theme::FS_SM).color(theme::SEV_MEDIUM));
            }
            if let Some(t) = cx.freeze { Self::thaw_ring(ui, t, out); }
        }

        section(ui, "IN PLAIN WORDS");
        if let Some(story) = &case.story {
            ui.label(egui::RichText::new(&story.headline).monospace().size(theme::FS_MD).color(theme::COLOR_TEXT));
            for (e, n) in &story.steps {
                let times = if *n > 1 { format!(" \u{00D7}{}", n) } else { String::new() };
                ui.label(egui::RichText::new(format!("\u{2022} {} ({}){} \u{2014} {}", e.name, e.term, times, e.plain))
                    .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
            }
            for n in &story.notes {
                ui.label(egui::RichText::new(n).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            }
        } else if let Some(e) = entry {
            ui.label(egui::RichText::new(format!("{} \u{2014} {}", e.name, e.plain)).monospace().size(theme::FS_MD).color(theme::COLOR_TEXT));
            if !e.innocent.is_empty() {
                ui.label(egui::RichText::new(format!("Often harmless when: {}", e.innocent)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            }
        }
        if let Some(todo) = case.story.as_ref().map(|s| s.first).filter(|t| !t.is_empty()).or(entry.map(|e| e.todo).filter(|t| !t.is_empty())) {
            ui.label(egui::RichText::new(format!("What to do: {}", todo)).monospace().size(theme::FS_SM).color(theme::P_PHOSPHOR));
        }

        if let Some(p) = &case.subject.process {
            section(ui, "ABOUT THE PROGRAM");
            match field_guide::for_process(p) {
                Some(pe) => {
                    ui.label(egui::RichText::new(format!("{} \u{2014} {}. {}", p, pe.name, pe.plain)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    if !pe.todo.is_empty() {
                        ui.label(egui::RichText::new(format!("Unusual for it: {}", pe.todo)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                    }
                }
                None => {
                    ui.label(egui::RichText::new(format!("{} isn't a program ThoughtSlayer describes \u{2014} that alone isn't a bad sign. {}",
                        p, match &case.subject.path { Some(path) => format!("Its file is {}.", path), None => "Its file location isn't known.".to_string() }))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                }
            }
        }

        if !case.evidence.is_empty() {
            section(ui, "EVIDENCE");
            for line in &case.evidence {
                if let Some(id) = crate::ui::field_guide::glossary_text(ui, line, theme::FS_XS + 0.5, theme::COLOR_TEXT_DIM, None) {
                    out.push(AcRequest::Run(Action::Explain(id)));
                }
            }
        }

        // Auto-triage (A5): the three questions, answered from the evidence.
        if !case.triage.is_empty() {
            section(ui, "THREE QUESTIONS");
            for t in &case.triage {
                let (sym, col) = match t.mark {
                    action_center::Mark::Good => ("\u{2714}", theme::EVIDENCE_POS),
                    action_center::Mark::Unsure => ("~", theme::SEV_MEDIUM),
                    action_center::Mark::Bad => ("\u{2716}", theme::EVIDENCE_NEG),
                };
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.label(egui::RichText::new(sym).monospace().size(theme::FS_SM).color(col).strong());
                    ui.label(egui::RichText::new(t.question).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    ui.label(egui::RichText::new(&t.answer).monospace().size(theme::FS_SM).color(col));
                });
            }
        }

        // Decision bar (G9): ONE recommended action, then the rest by weight.
        let acts = action_center::actions_for(case);
        let rec = action_center::recommend(case, &acts);
        section(ui, "WHAT TO DO");
        let mut clicked: Option<Action> = None;
        if let Some((i, why)) = &rec {
            let a = &acts[*i];
            let blocked = needs_admin(a) && !cx.elevated;
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(26, 22, 8))
                .stroke(egui::Stroke::new(1.0_f32, theme::HAZARD_YELLOW))
                .rounding(egui::Rounding::same(4.0))
                .inner_margin(egui::Margin::symmetric(10.0, 8.0))
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new("RECOMMENDED").monospace().size(theme::FS_XS).color(theme::HAZARD_YELLOW));
                        let resp = ui.add_enabled(!blocked, egui::Button::new(
                                egui::RichText::new(a.label()).monospace().size(theme::FS_MD).strong()
                                    .color(egui::Color32::from_rgb(20, 16, 6)))
                                .fill(theme::HAZARD_YELLOW).min_size(egui::vec2(0.0, 22.0)))
                            .on_hover_text(a.detail())
                            .on_disabled_hover_text("Needs Administrator \u{2014} use RESTART AS ADMINISTRATOR in the banner.");
                        risk_chip(ui, a.risk());
                        if resp.clicked() { clicked = Some(a.clone()); }
                    });
                    ui.label(egui::RichText::new(why).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                });
        }
        // The rest: reversible first; what can't be undone kept apart; dismiss last.
        let rec_i = rec.as_ref().map(|(i, _)| *i);
        let irreversible = |a: &Action| matches!(a, Action::EndProcess { .. } | Action::Kick(_));
        let groups: [(&str, Vec<&Action>); 2] = [
            ("OTHER OPTIONS", acts.iter().enumerate()
                .filter(|(i, a)| Some(*i) != rec_i && !irreversible(a) && !matches!(a, Action::Dismiss { .. }))
                .map(|(_, a)| a).collect()),
            ("CAN'T BE UNDONE", acts.iter().enumerate()
                .filter(|(i, a)| Some(*i) != rec_i && irreversible(a))
                .map(|(_, a)| a).collect()),
        ];
        for (title, list) in groups.iter() {
            if list.is_empty() { continue; }
            ui.add_space(4.0);
            ui.label(egui::RichText::new(*title).monospace().size(theme::FS_XS)
                .color(if title.starts_with("CAN'T") { theme::SEV_HIGH } else { theme::COLOR_TEXT_DIM }));
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                for a in list {
                    let blocked = needs_admin(a) && !cx.elevated;
                    let busy = matches!(a, Action::UpdateLists) && cx.updating;
                    let redundant = matches!(a, Action::ArmDeception) && cx.deception_on;
                    let enabled = !(blocked || busy || redundant);
                    let col = if !enabled { theme::COLOR_TEXT_DIM }
                              else if irreversible(a) { theme::SEV_HIGH } else { theme::COLOR_GOLD_BRIGHT };
                    let resp = ui.add_enabled(enabled, egui::Button::new(
                            egui::RichText::new(a.label()).monospace().size(theme::FS_SM).color(col)).fill(theme::COLOR_HEADER))
                        .on_hover_text(format!("{}\n\n{}", a.detail(), risk_words(a.risk())))
                        .on_disabled_hover_text(if blocked { "Needs Administrator \u{2014} use RESTART AS ADMINISTRATOR in the banner." }
                            else if busy { "A list update is already running." } else { "Already on." });
                    if resp.clicked() { clicked = Some((*a).clone()); }
                }
            });
        }
        if let Some(d) = acts.iter().enumerate().find(|(i, a)| Some(*i) != rec_i && matches!(a, Action::Dismiss { .. })).map(|(_, a)| a) {
            ui.add_space(6.0);
            if ui.add(egui::Button::new(egui::RichText::new(d.label()).monospace().size(theme::FS_XS)
                .color(theme::COLOR_TEXT_DIM)).frame(false)).on_hover_text(d.detail()).clicked() {
                clicked = Some(d.clone());
            }
        }
        if let Some(a) = clicked {
            match (&a, a.risk()) {
                (Action::CopyText(t), _) => {
                    ui.ctx().copy_text(t.clone());
                    self.note = Some(("File path copied".to_string(), true));
                }
                (_, Risk::Confirm) => self.confirm = Some(a.clone()),
                _ => { self.confirm = None; out.push(AcRequest::Run(a.clone())); }
            }
        }

        // Inline confirmation for actions that ask first.
        if let Some(c) = self.confirm.clone() {
            ui.add_space(8.0);
            egui::Frame::none()
                .fill(egui::Color32::from_rgb(28, 20, 8))
                .stroke(egui::Stroke::new(1.0_f32, theme::SEV_MEDIUM))
                .rounding(egui::Rounding::same(4.0))
                .inner_margin(egui::Margin::same(10.0))
                .show(ui, |ui| {
                    ui.label(egui::RichText::new(format!("{}?", c.label())).monospace().size(theme::FS_MD).color(theme::SEV_MEDIUM).strong());
                    ui.label(egui::RichText::new(c.detail()).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    // FREEZE: choose when it thaws by itself (never lock anyone out).
                    if let Action::Freeze { minutes, .. } = &c {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new("THAWS BY ITSELF").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                            for m in crate::core::containment::FREEZE_CHOICES {
                                let label = match m { 0 => "only when I thaw it".to_string(), m if m >= 60 => format!("in {} h", m / 60), m => format!("in {} min", m) };
                                if ui.selectable_label(*minutes == m, egui::RichText::new(label).monospace().size(theme::FS_SM)
                                    .color(if *minutes == m { theme::COLOR_FROZEN } else { theme::COLOR_TEXT })).clicked()
                                {
                                    if let Some(Action::Freeze { minutes: mm, .. }) = self.confirm.as_mut() { *mm = m; }
                                }
                            }
                        });
                    }
                    let c = self.confirm.clone().unwrap_or(c);
                    // Blast radius (A3): what this would touch, before it runs.
                    if !cx.impact.is_empty() {
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new("WHAT IT TOUCHES").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        for line in cx.impact {
                            ui.label(egui::RichText::new(format!("\u{2022} {}", line)).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        if ui.add(egui::Button::new(egui::RichText::new(format!("YES \u{2014} {}", c.label())).monospace()
                                .size(theme::FS_SM).color(theme::SEV_CRITICAL)).fill(egui::Color32::from_rgb(40, 14, 10))).clicked() {
                            out.push(AcRequest::Run(c.clone()));
                            self.confirm = None;
                        }
                        if ui.button(egui::RichText::new("CANCEL").monospace().size(theme::FS_SM)).clicked() {
                            self.confirm = None;
                        }
                    });
                });
        }
    }

    // ── TOOLS ─────────────────────────────────────────────────────

    fn show_tools(&mut self, ui: &mut egui::Ui, cx: &AcContext, out: &mut Vec<AcRequest>) {
        egui::ScrollArea::vertical().id_source("ac_tools").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 8.0).clamp(240.0, 860.0));
            section(ui, "BLOCK OR UNBLOCK AN ADDRESS");
            ui.label(egui::RichText::new("Type an internet address (IPv4 or IPv6). Blocking adds a Windows Firewall rule; everything is undoable from HISTORY.")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.tool_ip).id(egui::Id::new("ac_tool_ip"))
                    .hint_text("e.g. 203.0.113.9").font(egui::TextStyle::Monospace).desired_width(240.0));
                let ip = crate::utils::net::normalize_ip(self.tool_ip.trim());
                let valid = ip.parse::<std::net::IpAddr>().map_or(false, |a| !a.is_loopback() && !a.is_unspecified());
                let can = valid && cx.elevated;
                let why = if !cx.elevated { "Needs Administrator." } else { "Enter a valid address (not this computer's own)." };
                if ui.add_enabled(can, egui::Button::new(egui::RichText::new("BLOCK").monospace().size(theme::FS_SM)))
                    .on_disabled_hover_text(why).clicked() {
                    let a = Action::BlockIp(ip.clone());
                    if a.risk() == Risk::Confirm { self.confirm = Some(a); } else { out.push(AcRequest::Run(a)); }
                }
                if ui.add_enabled(can, egui::Button::new(egui::RichText::new("UNBLOCK").monospace().size(theme::FS_SM)))
                    .on_disabled_hover_text(why).clicked() {
                    out.push(AcRequest::Run(Action::UnblockIp(ip)));
                }
            });
            if let Some(c) = self.confirm.clone().filter(|c| matches!(c, Action::BlockIp(_))) {
                ui.label(egui::RichText::new(c.detail()).monospace().size(theme::FS_SM).color(theme::SEV_MEDIUM));
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new(format!("YES \u{2014} {}", c.label())).monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).clicked() {
                        out.push(AcRequest::Run(c));
                        self.confirm = None;
                    }
                    if ui.button("CANCEL").clicked() { self.confirm = None; }
                });
            }
            ui.label(egui::RichText::new("Every current rule is also listed in MONITOR \u{2192} ALERTS \u{2192} FIREWALL.")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));

            section(ui, "THREAT LISTS");
            ui.horizontal(|ui| {
                let label = if cx.updating { "UPDATING\u{2026}" } else { "UPDATE THE THREAT LISTS" };
                if ui.add_enabled(!cx.updating, egui::Button::new(egui::RichText::new(label).monospace().size(theme::FS_SM)))
                    .on_hover_text(Action::UpdateLists.detail()).clicked() {
                    self.confirm = Some(Action::UpdateLists);
                }
                ui.label(egui::RichText::new("downloads public lists \u{2014} asks first").monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
            });
            if self.confirm == Some(Action::UpdateLists) {
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new("YES \u{2014} download the lists").monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).clicked() {
                        out.push(AcRequest::Run(Action::UpdateLists));
                        self.confirm = None;
                    }
                    if ui.button("CANCEL").clicked() { self.confirm = None; }
                });
            }

            section(ui, "GEOIP DATABASE (WHERE ADDRESSES ARE ON THE MAP)");
            ui.label(egui::RichText::new(cx.geoip).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
            ui.horizontal(|ui| {
                let label = if cx.geo_updating { "UPDATING\u{2026}".to_string() }
                            else { format!("UPDATE THE GEOIP DATABASE (~{} MB)", crate::core::geo_update::APPROX_MB) };
                if ui.add_enabled(!cx.geo_updating, egui::Button::new(egui::RichText::new(label).monospace().size(theme::FS_SM)))
                    .on_hover_text(Action::UpdateGeoIp.detail()).clicked() {
                    self.confirm = Some(Action::UpdateGeoIp);
                }
                ui.label(egui::RichText::new("from db-ip.com \u{2014} asks first").monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
            });
            if self.confirm == Some(Action::UpdateGeoIp) {
                ui.label(egui::RichText::new(Action::UpdateGeoIp.detail()).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new("YES \u{2014} download it").monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).clicked() {
                        out.push(AcRequest::Run(Action::UpdateGeoIp));
                        self.confirm = None;
                    }
                    if ui.button("CANCEL").clicked() { self.confirm = None; }
                });
            }

            section(ui, "HOSTNAME LOOKUPS (NAMES FOR ADDRESSES)");
            ui.label(egui::RichText::new(cx.hostnames).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
            ui.label(egui::RichText::new("Shows a name instead of a bare number by asking your DNS server. A lookup can reach the name server of whoever owns the address, so an attacker who controls it may see that someone looked. When off, names that programs looked up themselves still show.")
                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            ui.horizontal(|ui| {
                if cx.hostnames_on {
                    let a = Action::SetHostnameLookups(false);
                    if ui.button(egui::RichText::new("TURN LOOKUPS OFF").monospace().size(theme::FS_SM))
                        .on_hover_text(a.detail()).clicked() {
                        out.push(AcRequest::Run(a));
                    }
                    ui.label(egui::RichText::new("stops at once \u{2014} undo in HISTORY").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                } else {
                    let a = Action::SetHostnameLookups(true);
                    if ui.button(egui::RichText::new("TURN LOOKUPS ON").monospace().size(theme::FS_SM))
                        .on_hover_text(a.detail()).clicked() {
                        self.confirm = Some(a);
                    }
                    ui.label(egui::RichText::new("uses your DNS server \u{2014} asks first").monospace().size(theme::FS_XS).color(theme::SEV_MEDIUM));
                }
            });
            if self.confirm == Some(Action::SetHostnameLookups(true)) {
                ui.label(egui::RichText::new(Action::SetHostnameLookups(true).detail()).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new("YES \u{2014} turn lookups on").monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).clicked() {
                        out.push(AcRequest::Run(Action::SetHostnameLookups(true)));
                        self.confirm = None;
                    }
                    if ui.button("CANCEL").clicked() { self.confirm = None; }
                });
            }

            section(ui, "DECEPTION");
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(if cx.deception_on { "ARMED \u{2014} decoys and canary names are set." } else { "Off." })
                    .monospace().size(theme::FS_SM).color(if cx.deception_on { theme::COLOR_FRIEND } else { theme::COLOR_TEXT_DIM }));
                if ui.small_button("arm / disarm on the DASHBOARD \u{2192}").clicked() {
                    out.push(AcRequest::Run(Action::GoTo(Place::Dashboard)));
                }
            });

            section(ui, "TUNING \u{2014} ALERTS YOU'VE SILENCED");
            ui.label(egui::RichText::new("Mark the same kind of alert reviewed three times and a rule is offered here. Rules silence the alert only; the detection still feeds incidents.")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            for s in cx.suggestions {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(format!("SUGGESTED  {} for {}{} \u{2014} reviewed {}\u{00D7}", s.tag, s.process,
                        if s.publisher.is_empty() { String::new() } else { format!(" ({})", s.publisher) }, s.count))
                        .monospace().size(theme::FS_SM).color(theme::SEV_MEDIUM));
                    let a = Action::AddTuneRule { tag: s.tag.clone(), process: s.process.clone(), publisher: s.publisher.clone() };
                    if ui.add(egui::Button::new(egui::RichText::new("CREATE RULE").monospace().size(theme::FS_XS))).on_hover_text(a.detail()).clicked() {
                        out.push(AcRequest::Run(a));
                    }
                });
            }
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64();
            for r in cx.rules {
                ui.horizontal_wrapped(|ui| {
                    let days = ((r.expires - now) / 86_400.0).max(0.0).ceil();
                    ui.label(egui::RichText::new(format!("{} for {}{} \u{2014} silenced {} \u{00B7} expires in {} days", r.tag, r.process,
                        if r.publisher.is_empty() { String::new() } else { format!(" ({})", r.publisher) }, r.hits, days))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                    let a = Action::RemoveTuneRule { id: r.id, tag: r.tag.clone(), process: r.process.clone(), publisher: r.publisher.clone() };
                    if ui.small_button(egui::RichText::new("remove").monospace().size(theme::FS_XS)).on_hover_text(a.detail()).clicked() {
                        out.push(AcRequest::Run(a));
                    }
                });
            }
            if cx.suggestions.is_empty() && cx.rules.is_empty() {
                ui.label(egui::RichText::new("No rules yet.").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            }

            section(ui, "FIELD GUIDE");
            if ui.button(egui::RichText::new("EXPORT THE PRINTABLE FIELD GUIDE").monospace().size(theme::FS_SM))
                .on_hover_text(Action::ExportGuide.detail()).clicked() {
                out.push(AcRequest::Run(Action::ExportGuide));
            }

            section(ui, "ALWAYS AVAILABLE ELSEWHERE");
            ui.label(egui::RichText::new("Right-click any connection, alert or map marker for Inspect, Mark, Block, Cut and Explain. Zero-Trust allow-lists live in MONITOR \u{2192} POLICY.")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
        });
    }

    // ── HISTORY ───────────────────────────────────────────────────

    fn show_history(&mut self, ui: &mut egui::Ui, cx: &AcContext, out: &mut Vec<AcRequest>) {
        if cx.history.is_empty() {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.label(egui::RichText::new("No actions yet.").monospace().size(theme::FS_LG).color(theme::COLOR_TEXT_DIM));
                ui.label(egui::RichText::new("Everything you do here is recorded, with an undo wherever one exists.")
                    .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }
        egui::ScrollArea::vertical().id_source("ac_history").auto_shrink([false, false]).show(ui, |ui| {
            for r in cx.history.recent() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(egui::RichText::new(fmt_time(r.ts)).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                    ui.label(egui::RichText::new(&r.what).monospace().size(theme::FS_SM)
                        .color(if r.undone { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT }));
                    ui.label(egui::RichText::new(format!("\u{2014} {}", r.outcome)).monospace().size(theme::FS_XS)
                        .color(if r.ok { theme::COLOR_FRIEND } else { theme::SEV_HIGH }));
                    if let Some(u) = &r.undo {
                        if r.undone {
                            ui.label(egui::RichText::new("(undone)").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        } else if ui.small_button(egui::RichText::new(format!("undo: {}", u.label())).monospace().size(theme::FS_XS)).clicked() {
                            out.push(AcRequest::Undo(r.id));
                        }
                    }
                });
            }
        });
    }
}

fn fmt_time(ts: f64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(ts as i64, 0).single() {
        Some(dt) if dt.date_naive() == Local::now().date_naive() => dt.format("%H:%M:%S").to_string(),
        Some(dt) => dt.format("%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}
