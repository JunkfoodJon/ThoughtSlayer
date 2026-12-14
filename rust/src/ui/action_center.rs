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
    /// The intro setting: "full" · "short" · "off".
    SetIntro(&'static str),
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
    /// Start with Windows: the state in words, whether the task is ours and
    /// on, whether a task exists at all, and why it can't be turned on.
    pub autostart:        &'a str,
    pub autostart_on:     bool,
    pub autostart_exists: bool,
    pub autostart_block:  Option<&'a str>,
    /// Blast radius of the action awaiting confirmation (A3), from local data.
    pub impact:       &'a [String],
    /// A6: shapes dismissed often enough to offer a rule, and the live rules.
    pub suggestions:  &'a [crate::core::tuning::Suggestion],
    pub rules:        &'a [crate::core::tuning::TuneRule],
    /// The selected case's facts, signed (+ explains it, − counts against).
    pub evidence:     &'a [(i16, String)],
    /// What the selected case's recommended action would touch (A3).
    pub rec_touch:    &'a [String],
    /// Actions recorded today (the empty queue says so).
    pub handled_today: usize,
    /// Decoy ports armed, and the threat lists' age in words (the tools).
    pub decoys:       usize,
    pub lists_note:   &'a str,
    /// UNIX seconds.
    pub now:          f64,
    /// The intro setting (board H): "full" · "short" · "off".
    pub intro_mode:   &'a str,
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
    ui.add_space(14.0);
    theme::panel_head(ui, title, None);
    ui.add_space(2.0);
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

        // ── Head (board E): the title, the tabs on a hairline, the check ──
        let head = ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 16.0;
            // The title, at the size of a section's one big line (it was a
            // 40 px fringed banner that cost a row of the queue).
            let g = theme::spaced(ui.painter(), "ACTION CENTER", theme::display(theme::FS_HERO), theme::COLOR_GOLD_BRIGHT, 1.0);
            let (r, _) = ui.allocate_exact_size(g.size(), egui::Sense::hover());
            ui.painter().galley(r.min, g, theme::COLOR_GOLD_BRIGHT);
            ui.label(egui::RichText::new("what needs you, and what you can do about it").font(theme::mono(theme::FS_MD)).color(theme::COLOR_TEXT_2));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 16.0;
                if theme::button(ui, theme::Btn::Secondary, "Is my computer OK?", false, true)
                    .on_hover_text("One answer and five plain lines: threats, what ThoughtSlayer can see, what changed since your last check, open doors, and remote control. Reads what's already known \u{2014} nothing is scanned or sent.")
                    .clicked()
                {
                    out.push(AcRequest::Check);
                }
                // The tabs sit on one hairline (board E's mini tabs).
                let tabs_rect = ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 0.0;
                    let urgent = cx.cases.iter().any(|c| c.concern >= field_guide::Concern::High);
                    let mut tabs: Vec<(Tab, &str, Option<(String, egui::Color32)>)> = vec![
                        (Tab::Queue, "Needs you", (!cx.cases.is_empty()).then(|| (cx.cases.len().to_string(), if urgent { theme::SEV_HIGH } else { theme::COLOR_GOLD_BRIGHT }))),
                        (Tab::Tools, "Tools", None),
                        (Tab::History, "History", (!cx.history.is_empty()).then(|| (cx.history.len().to_string(), theme::COLOR_GOLD_BRIGHT))),
                    ];
                    // The last check stays one click away.
                    if self.check.is_some() { tabs.push((Tab::Check, "Check", None)); }
                    // Laid out right to left: draw them reversed.
                    for (t, label, badge) in tabs.into_iter().rev() {
                        if theme::tab_button_h(ui, self.tab == t, label, badge, theme::TAB_H + 2.0).clicked() {
                            self.tab = t;
                            self.confirm = None;
                        }
                    }
                }).response.rect;
                ui.painter().hline(tabs_rect.x_range(), tabs_rect.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));
                if let Some((note, ok)) = &self.note {
                    let w = ui.available_width() - 20.0;
                    if w > 120.0 {
                        ui.add(egui::Label::new(egui::RichText::new(note).font(theme::mono(theme::FS_XS))
                            .color(if *ok { theme::COLOR_FRIEND } else { theme::SEV_HIGH })).truncate());
                    }
                }
            });
        }).response.rect;
        // The head and the queue's own words are clear of the plate's lines
        // (board E: data-plate="clear").
        crate::ui::crt::plate_note_rect(ui.ctx(), head.expand2(egui::vec2(4.0, 6.0)));
        ui.add_space(16.0);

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
        let frame = theme::panel_frame().inner_margin(egui::Margin { left: 22.0, right: 18.0, top: 16.0, bottom: 16.0 });
        let resp = frame.show(ui, |ui| {
            ui.set_width(ui.available_width().min(980.0));
            ui.label(theme::lbl("// is my computer ok?"));
            ui.label(egui::RichText::new(r.answer.word()).font(theme::display(52.0)).color(color));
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
            if theme::button(ui, theme::Btn::Primary, "Check again", false, true).on_hover_text("Reads what ThoughtSlayer already knows \u{2014} nothing is scanned or sent.").clicked()
            {
                out.push(AcRequest::Check);
            }
        });
        // Left accent in the answer's colour, and the sweep line itself.
        let rect = resp.response.rect;
        let p = ui.painter();
        theme::paint_bezel(p, rect, color);
        p.rect_filled(egui::Rect::from_min_max(rect.left_top() + egui::vec2(0.0, 12.0), egui::pos2(rect.left() + 2.0, rect.bottom() - 12.0)), 0.0, color);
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

    // ── NEEDS YOU (board E: ranked queue · the case · history and tools) ─

    fn show_queue(&mut self, ui: &mut egui::Ui, cx: &AcContext, out: &mut Vec<AcRequest>) {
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
        let gap = 16.0;
        let wide = avail.x >= 1180.0;
        let list_w = if wide { 340.0 } else { (avail.x * 0.34).clamp(260.0, 340.0) };
        let aside_w = if wide { 360.0 } else { 0.0 };
        let mid_w = (avail.x - list_w - aside_w - gap * if wide { 2.0 } else { 1.0 }).max(320.0);
        let mut pick: Option<String> = None;

        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            // ── The ranked queue ──
            ui.allocate_ui_with_layout(egui::vec2(list_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(list_w);
                egui::ScrollArea::vertical().id_source("ac_list").auto_shrink([false, true]).show(ui, |ui| {
                    ui.spacing_mut().item_spacing.y = 10.0;
                    let r = ui.label(theme::lbl("ranked \u{00B7} most important first")).rect;
                    crate::ui::crt::plate_note_rect(ui.ctx(), r.expand(4.0));
                    if cx.cases.is_empty() {
                        let fr = theme::panel_frame().inner_margin(egui::Margin::symmetric(18.0, 22.0));
                        theme::panel_with(ui, fr, theme::COLOR_FRIEND, |ui| {
                            ui.set_width(list_w - 38.0);
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.label(egui::RichText::new("\u{25CF} NOTHING NEEDS YOU").font(theme::display(32.0)).color(theme::COLOR_FRIEND));
                            ui.add(egui::Label::new(egui::RichText::new(format!("{} thing{} handled today. Undo, where there is one, is in History.",
                                cx.handled_today, if cx.handled_today == 1 { "" } else { "s" }))
                                .font(theme::mono(12.5)).color(theme::COLOR_TEXT_2)).wrap());
                        });
                    }
                    for c in cx.cases {
                        let sel = self.selected.as_deref() == Some(c.id.as_str());
                        if queue_card(ui, c, sel, cx.now).clicked() { pick = Some(c.id.clone()); }
                    }
                    if cx.hidden > 0 {
                        ui.label(egui::RichText::new(format!("{} reviewed item{} put away \u{2014} back when something new happens (undo in History).",
                            cx.hidden, if cx.hidden == 1 { "" } else { "s" })).font(theme::mono(11.5)).color(theme::COLOR_TEXT_DIM));
                    }
                    let r = ui.add(egui::Label::new(egui::RichText::new("Only detections and setup gaps land here. Routine noise stays in the log.")
                        .font(theme::mono(11.5)).color(theme::COLOR_TEXT_DIM)).wrap()).rect;
                    crate::ui::crt::plate_note_rect(ui.ctx(), r.expand(4.0));
                });
            });
            // ── The case ──
            let case = self.selected.as_ref().and_then(|s| cx.cases.iter().find(|c| &c.id == s));
            ui.allocate_ui_with_layout(egui::vec2(mid_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(mid_w);
                ui.set_max_width(mid_w);
                if let Some(case) = case {
                    egui::ScrollArea::vertical().id_source("ac_detail").auto_shrink([false, false]).show(ui, |ui| {
                        self.case_detail(ui, cx, case, mid_w, out);
                    });
                }
            });
            // ── History · undoable, and the tools ──
            if wide {
                ui.allocate_ui_with_layout(egui::vec2(aside_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                    ui.set_width(aside_w);
                    ui.spacing_mut().item_spacing.y = 14.0;
                    self.aside(ui, cx, aside_w, out);
                });
            }
        });
        if let Some(id) = pick {
            if self.selected.as_ref() != Some(&id) { self.confirm = None; }
            self.selected = Some(id);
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
            p.text(c, egui::Align2::CENTER_CENTER, label, theme::mono(theme::FS_XS), theme::COLOR_TEXT);
            ui.vertical(|ui| {
                ui.label(egui::RichText::new(match t.until {
                    Some(u) => format!("thaws by itself at {}", crate::core::safety_check::when(u, now)),
                    None => "stays paused until you thaw it".to_string(),
                }).font(theme::mono(theme::FS_SM)).color(theme::COLOR_FROZEN));
                ui.horizontal(|ui| {
                    if t.until.is_some() && theme::button(ui, theme::Btn::Quiet, "+30 min", true, true)
                        .on_hover_text("Keep it paused half an hour longer (undo in History).").clicked()
                    {
                        out.push(AcRequest::Run(Action::ExtendFreeze { pid: t.pid, name: t.name.clone(), minutes: 30 }));
                    }
                    if theme::button(ui, theme::Btn::Quiet, "Thaw now", true, true)
                        .on_hover_text("Let it run again and lift its network jail.").clicked()
                    {
                        out.push(AcRequest::Run(Action::Thaw { pid: t.pid, name: t.name.clone() }));
                    }
                });
            });
        });
        if t.until.is_some() { ui.ctx().request_repaint_after(std::time::Duration::from_secs(1)); }
    }

    fn case_detail(&mut self, ui: &mut egui::Ui, cx: &AcContext, case: &Case, w: f32, out: &mut Vec<AcRequest>) {
        let entry = field_guide::get(case.guide);
        let acts = action_center::actions_for(case);
        let rec = action_center::recommend(case, &acts);
        let rec_i = rec.as_ref().map(|(i, _)| *i);
        let mut clicked: Option<Action> = None;
        let col = concern_color(case.concern);
        let frame = theme::panel_frame().inner_margin(egui::Margin::symmetric(24.0, 22.0));
        theme::panel_with(ui, frame, if case.concern >= field_guide::Concern::High { col } else { theme::P_PHOSPHOR }, |ui| {
            let iw = w - 50.0;
            ui.set_width(iw);
            ui.spacing_mut().item_spacing.y = 8.0;
            // Head: severity · kind ─── when.
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                theme::sev_tag(ui, case.concern.short(), col);
                ui.label(theme::lbl(&source_label(case)));
                let ago = case_ago(case, cx.now);
                let aw = ui.painter().layout_no_wrap(ago.to_uppercase(), theme::strong(theme::FS_XS), theme::COLOR_TEXT_DIM).size().x + 22.0;
                let (r, _) = ui.allocate_exact_size(egui::vec2((ui.available_width() - aw).max(20.0), 7.0), egui::Sense::hover());
                theme::paint_rule(ui.painter(), r);
                ui.label(theme::lbl(&ago));
            });
            ui.add(egui::Label::new(egui::RichText::new(&case.title).font(theme::strong(22.0)).color(theme::COLOR_TEXT)).wrap());
            let mut job = egui::text::LayoutJob::default();
            job.append("Should I worry? ", 0.0, egui::TextFormat { font_id: theme::strong(14.0), color: col, ..Default::default() });
            job.append(case.concern.answer(), 0.0, egui::TextFormat { font_id: theme::mono(14.0), color: col, ..Default::default() });
            job.wrap.max_width = iw;
            ui.label(job);
            // U4 — a frozen program's clock (only for the case it was gathered for).
            if self.selected.as_deref() == Some(case.id.as_str()) {
                if let Some(t) = cx.freeze { Self::thaw_ring(ui, t, out); }
            }
            ui.add_space(8.0);

            // In plain words │ evidence, side by side when there's room.
            let two = iw >= 540.0;
            let col_w = if two { (iw - 20.0) / 2.0 } else { iw };
            let plain = {
                let mut t = match (&case.story, entry) {
                    (Some(s), _) => s.headline.clone(),
                    (None, Some(e)) => format!("{} \u{2014} {}", e.name, e.plain),
                    (None, None) => case.title.clone(),
                };
                if let Some(todo) = case.story.as_ref().map(|s| s.first).filter(|t| !t.is_empty()).or(entry.map(|e| e.todo).filter(|t| !t.is_empty())) {
                    t.push_str(" What to do: ");
                    t.push_str(todo);
                }
                t
            };
            let plain_col = |ui: &mut egui::Ui| {
                ui.set_width(col_w);
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.label(theme::lbl("in plain words"));
                let mut job = egui::text::LayoutJob::default();
                job.append(&plain, 0.0, egui::TextFormat { font_id: theme::mono(13.5), color: theme::COLOR_TEXT, line_height: Some(21.6), ..Default::default() });
                job.wrap.max_width = col_w;
                ui.label(job);
            };
            let mut explain: Option<&'static str> = None;
            let mut ev_col = |ui: &mut egui::Ui| {
                ui.set_width(col_w);
                ui.spacing_mut().item_spacing.y = 6.0;
                ui.label(theme::lbl("evidence"));
                if cx.evidence.is_empty() {
                    ui.label(egui::RichText::new("Nothing more on record.").font(theme::mono(12.5)).color(theme::COLOR_TEXT_DIM));
                }
                for (wgt, t) in cx.evidence.iter().take(8) {
                    let (s, sc) = if *wgt > 0 { ("+", theme::EVIDENCE_POS) } else if *wgt < 0 { ("\u{2212}", theme::EVIDENCE_NEG) } else { ("\u{00B7}", theme::COLOR_TEXT_DIM) };
                    ui.horizontal_top(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let (r, _) = ui.allocate_exact_size(egui::vec2(14.0, 16.0), egui::Sense::hover());
                        ui.painter().text(r.center(), egui::Align2::CENTER_CENTER, s, theme::strong(13.0), sc);
                        ui.set_max_width(col_w - 22.0);
                        if let Some(id) = crate::ui::field_guide::glossary_text(ui, t, 12.5, theme::COLOR_TEXT_2, None) { explain = Some(id); }
                    });
                }
            };
            if two {
                ui.horizontal_top(|ui| {
                    ui.spacing_mut().item_spacing.x = 20.0;
                    ui.vertical(|ui| plain_col(ui));
                    ui.vertical(|ui| ev_col(ui));
                });
            } else {
                plain_col(ui);
                ui.add_space(8.0);
                ev_col(ui);
            }
            if let Some(id) = explain { out.push(AcRequest::Run(Action::Explain(id))); }
            ui.add_space(8.0);

            // What to do: the recommended card, then the other options.
            section_rule(ui, "what to do");
            if let Some((i, why)) = &rec {
                let a = &acts[*i];
                let blocked = needs_admin(a) && !cx.elevated;
                let card = egui::Frame::none().fill(egui::Color32::from_rgb(27, 23, 9)).rounding(4.0)
                    .stroke(egui::Stroke::new(1.0_f32, theme::COLOR_GOLD_BRIGHT.gamma_multiply(0.55)))
                    .inner_margin(egui::Margin::same(16.0));
                card.show(ui, |ui| {
                    ui.set_width(iw - 34.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 16.0;
                        let label = rec_label(a);
                        let bw = ui.painter().layout_no_wrap(label.to_uppercase(), theme::strong(13.0), theme::COLOR_INK).size().x + 40.0 + label.len() as f32 * 1.1;
                        ui.vertical(|ui| {
                            ui.set_width((iw - 34.0 - bw - 16.0).max(200.0));
                            ui.spacing_mut().item_spacing.y = 6.0;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 8.0;
                                ui.label(theme::lbl("recommended").color(theme::COLOR_GOLD_BRIGHT));
                                tag(ui, action_tag(a, cx.elevated));
                            });
                            ui.add(egui::Label::new(egui::RichText::new(why).font(theme::mono(13.0)).color(theme::COLOR_TEXT_2)).wrap());
                            if !cx.rec_touch.is_empty() {
                                let mut job = egui::text::LayoutJob::default();
                                job.append("Touches: ", 0.0, egui::TextFormat { font_id: theme::strong(12.0), color: theme::COLOR_TEXT_2, ..Default::default() });
                                job.append(&cx.rec_touch.join("; "), 0.0, egui::TextFormat { font_id: theme::mono(12.0), color: theme::COLOR_TEXT_DIM, ..Default::default() });
                                job.wrap.max_width = (iw - 34.0 - bw - 16.0).max(200.0);
                                ui.label(job);
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            let resp = big_button(ui, &label, !blocked);
                            let resp = if blocked { resp.on_hover_text("Needs Administrator \u{2014} use Restart as admin.") } else { resp.on_hover_text(a.detail()) };
                            if resp.clicked() && !blocked { clicked = Some(a.clone()); }
                        });
                    });
                });
            }
            // The other options, one per row: button · what it does · tag.
            let others: Vec<&Action> = acts.iter().enumerate()
                .filter(|(i, a)| Some(*i) != rec_i && !matches!(a, Action::Dismiss { .. } | Action::Explain(_)))
                .map(|(_, a)| a).collect();
            if !others.is_empty() {
                ui.add_space(4.0);
                ui.label(theme::lbl("other options"));
                for a in others {
                    let blocked = needs_admin(a) && !cx.elevated;
                    let busy = matches!(a, Action::UpdateLists) && cx.updating;
                    let redundant = matches!(a, Action::ArmDeception) && cx.deception_on;
                    let enabled = !(blocked || busy || redundant);
                    let danger = matches!(a, Action::EndProcess { .. } | Action::Kick(_) | Action::BlockIp(_) | Action::MarkFoe(_));
                    egui::Frame::none().rounding(4.0).stroke(egui::Stroke::new(1.0_f32, theme::COLOR_HAIR))
                        .inner_margin(egui::Margin::symmetric(12.0, 8.0)).show(ui, |ui| {
                            ui.set_width(iw - 26.0);
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 12.0;
                                let resp = theme::button(ui, if danger { theme::Btn::Danger } else { theme::Btn::Secondary }, &a.label(), true, enabled);
                                let resp = if enabled { resp.on_hover_text(a.detail()) }
                                    else { resp.on_hover_text(if blocked { "Needs Administrator \u{2014} use Restart as admin." }
                                        else if busy { "A list update is already running." } else { "Already on." }) };
                                if resp.clicked() && enabled { clicked = Some(a.clone()); }
                                let tg = action_tag(a, cx.elevated);
                                let tw = tag_width(ui, tg);
                                let nw = (ui.available_width() - tw - 12.0).max(120.0);
                                ui.allocate_ui_with_layout(egui::vec2(nw, 18.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                    ui.set_width(nw);
                                    ui.add(egui::Label::new(egui::RichText::new(first_sentence(&a.detail()))
                                        .font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_2)).truncate());
                                });
                                tag(ui, tg);
                            });
                        });
                }
            }

            // Inline confirmation for actions that ask first.
            if let Some(c) = self.confirm.clone() {
                ui.add_space(6.0);
                let frame = theme::panel_frame().fill(egui::Color32::from_rgb(28, 20, 8)).stroke(egui::Stroke::new(1.0_f32, theme::SEV_MEDIUM.gamma_multiply(0.6)))
                    .inner_margin(egui::Margin::symmetric(16.0, 14.0));
                theme::panel_with(ui, frame, theme::SEV_MEDIUM, |ui| {
                    ui.set_width(iw - 34.0);
                    ui.label(egui::RichText::new(format!("{}?", c.label())).font(theme::strong(theme::FS_LG)).color(theme::SEV_MEDIUM));
                    ui.add(egui::Label::new(egui::RichText::new(c.detail()).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT)).wrap());
                    // FREEZE: choose when it thaws by itself (never lock anyone out).
                    if let Action::Freeze { minutes, .. } = &c {
                        ui.add_space(6.0);
                        ui.horizontal_wrapped(|ui| {
                            ui.label(theme::lbl("thaws by itself"));
                            for m in crate::core::containment::FREEZE_CHOICES {
                                let label = match m { 0 => "only when I thaw it".to_string(), m if m >= 60 => format!("in {} h", m / 60), m => format!("in {} min", m) };
                                if theme::chip(ui, *minutes == m, &label, None, None).clicked() {
                                    if let Some(Action::Freeze { minutes: mm, .. }) = self.confirm.as_mut() { *mm = m; }
                                }
                            }
                        });
                    }
                    let c = self.confirm.clone().unwrap_or(c);
                    // Blast radius (A3): what this would touch, before it runs.
                    if !cx.impact.is_empty() {
                        ui.add_space(6.0);
                        ui.label(theme::lbl("what it touches"));
                        for line in cx.impact {
                            ui.add(egui::Label::new(egui::RichText::new(format!("\u{2022} {}", line)).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT)).wrap());
                        }
                    }
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        if theme::button(ui, theme::Btn::DangerPrimary, &c.label(), false, true).clicked() {
                            out.push(AcRequest::Run(c.clone()));
                            self.confirm = None;
                        }
                        if theme::button(ui, theme::Btn::Secondary, "Cancel", false, true).clicked() {
                            self.confirm = None;
                        }
                    });
                });
            }

            // It was me · remind me · explain.
            ui.add_space(4.0);
            let (sep, _) = ui.allocate_exact_size(egui::vec2(iw, 1.0), egui::Sense::hover());
            ui.painter().hline(sep.x_range(), sep.center().y, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 12.0;
                let dismiss = acts.iter().find(|a| matches!(a, Action::Dismiss { .. })).cloned();
                let r = theme::button(ui, theme::Btn::Quiet, "It was me \u{2014} mark as expected", true, dismiss.is_some());
                match &dismiss {
                    Some(d) => if r.on_hover_text(d.detail()).clicked() { clicked = Some(d.clone()); },
                    None => { r.on_hover_text(match case.source {
                        CaseSource::Frozen => "A program you froze stays here until you thaw it or end it.",
                        CaseSource::Probation => "Close this card with \u{201C}Keep watching\u{201D} above.",
                        _ => "This one stays until it's dealt with.",
                    }); }
                }
                let snooze = Action::Snooze { case: case.id.clone(), until: cx.now + 3600.0 };
                if theme::button(ui, theme::Btn::Quiet, "Remind me in 1 h", true, true).on_hover_text(snooze.detail()).clicked() {
                    clicked = Some(snooze);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let term = entry.map(|e| e.term).unwrap_or("this");
                    if theme::button(ui, theme::Btn::Quiet, &format!("Explain {} \u{2197}", term), true, true).clicked() {
                        clicked = Some(Action::Explain(case.guide));
                    }
                });
            });
        });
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
    }

    /// The right column: what you did (undoable), and the tools.
    fn aside(&mut self, ui: &mut egui::Ui, cx: &AcContext, w: f32, out: &mut Vec<AcRequest>) {
        let fr = theme::panel_frame().inner_margin(egui::Margin::same(16.0));
        theme::panel_with(ui, fr, theme::P_PHOSPHOR, |ui| {
            ui.set_width(w - 34.0);
            ui.spacing_mut().item_spacing.y = 2.0;
            section_rule(ui, "history \u{00B7} undoable");
            if cx.history.is_empty() {
                ui.label(egui::RichText::new("Nothing yet. Every action lands here, with its undo.").font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_DIM));
            }
            let newest = cx.history.recent().next().map(|r| r.ts);
            for r in cx.history.recent().take(5) {
                let (row, _) = ui.allocate_exact_size(egui::vec2(w - 34.0, 40.0), egui::Sense::hover());
                let p = ui.painter();
                p.text(egui::pos2(row.left(), row.center().y), egui::Align2::LEFT_CENTER, short_when(r.ts, cx.now), theme::mono(theme::FS_SM), theme::COLOR_TEXT_DIM);
                let bw = 86.0;
                let tx = row.left() + 54.0;
                let tw = row.width() - 54.0 - bw - 10.0;
                let g = crate::ui::grid::elided(p, &r.what, if r.undone { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT }, theme::FS_SM, tw);
                p.galley(egui::pos2(tx, row.top() + 6.0), g, theme::COLOR_TEXT);
                let n = crate::ui::grid::elided(p, &r.outcome, theme::COLOR_TEXT_DIM, theme::FS_XS, tw);
                p.galley(egui::pos2(tx, row.top() + 22.0), n, theme::COLOR_TEXT_DIM);
                dashed(p, row.x_range(), row.bottom() - 0.5);
                let br = egui::Rect::from_min_size(egui::pos2(row.right() - bw, row.center().y - 14.0), egui::vec2(bw, 28.0));
                let (label, enabled) = match (&r.undo, r.undone) {
                    (Some(_), true) => ("Undone".to_string(), false),
                    (Some(u), false) => (undo_verb(u).to_string(), true),
                    (None, _) => ("\u{2014}".to_string(), false),
                };
                let resp = ui.allocate_ui_at_rect(br, |ui| ui.with_layout(egui::Layout::right_to_left(egui::Align::Center),
                    |ui| theme::button(ui, theme::Btn::Secondary, &label, true, enabled)).inner).inner;
                if let Some(u) = &r.undo { if !r.undone && resp.on_hover_text(format!("Undo: {}", u.label())).clicked() { out.push(AcRequest::Undo(r.id)); } }
            }
            // Just done: the undo window drains (it stays in History after).
            if let Some(ts) = newest {
                let left = (1.0 - (cx.now - ts) / 10.0) as f32;
                if left > 0.0 {
                    ui.add_space(8.0);
                    let (bar, _) = ui.allocate_exact_size(egui::vec2(w - 34.0, 3.0), egui::Sense::hover());
                    theme::paint_evidence_bar(ui.painter(), bar, left, theme::COLOR_GOLD_BRIGHT);
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new("Undo stays in History after the bar empties.").font(theme::mono(theme::FS_XS)).color(theme::COLOR_TEXT_DIM));
                    ui.ctx().request_repaint_after(std::time::Duration::from_millis(100));
                }
            }
        });
        let fr = theme::panel_frame().inner_margin(egui::Margin::same(16.0));
        theme::panel_with(ui, fr, theme::P_PHOSPHOR, |ui| {
            ui.set_width(w - 34.0);
            ui.spacing_mut().item_spacing.y = 10.0;
            section_rule(ui, "tools");
            let tools: [(&str, String, Tag); 5] = [
                ("Block or unblock an address", "named rules, listed in History".into(), if cx.elevated { Tag::Undoable } else { Tag::NeedsAdmin }),
                ("Freeze a program", format!("thaws by itself after {} min", crate::core::containment::DEFAULT_FREEZE_MINUTES), Tag::Undoable),
                ("Update the threat lists", cx.lists_note.to_string(), Tag::AsksFirst),
                ("Hostname lookups", if cx.hostnames_on { "ON \u{2014} asks your DNS server".into() } else { "OFF".into() }, if cx.hostnames_on { Tag::Undoable } else { Tag::AsksFirst }),
                ("Deception tripwires", if cx.deception_on { format!("{} decoy{} armed", cx.decoys, if cx.decoys == 1 { "" } else { "s" }) } else { "off \u{2014} 0 decoys armed".into() }, Tag::AsksFirst),
            ];
            for (name, note, tg) in tools {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.0;
                    let tw = tag_width(ui, tg);
                    ui.vertical(|ui| {
                        ui.set_width((w - 34.0 - tw - 10.0).max(120.0));
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.label(egui::RichText::new(name).font(theme::mono(12.5)).color(theme::COLOR_TEXT));
                        ui.label(egui::RichText::new(note).font(theme::mono(theme::FS_XS)).color(theme::COLOR_TEXT_DIM));
                    });
                    tag(ui, tg);
                });
            }
            if theme::button(ui, theme::Btn::Secondary, "Open all tools", true, true).clicked() {
                self.tab = Tab::Tools;
                self.confirm = None;
            }
        });
    }

    // ── TOOLS ─────────────────────────────────────────────────────

    fn show_tools(&mut self, ui: &mut egui::Ui, cx: &AcContext, out: &mut Vec<AcRequest>) {
        egui::ScrollArea::vertical().id_source("ac_tools").auto_shrink([false, false]).show(ui, |ui| {
            ui.set_max_width((ui.available_width() - 8.0).clamp(240.0, 860.0));
            section(ui, "BLOCK OR UNBLOCK AN ADDRESS");
            ui.label(egui::RichText::new("Type an internet address (IPv4 or IPv6). A block lasts until you lift it; everything is undoable from HISTORY.")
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

            section(ui, "START WITH WINDOWS");
            ui.label(egui::RichText::new(cx.autostart).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
            if let Some(why) = cx.autostart_block {
                ui.label(egui::RichText::new(why).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            }
            ui.horizontal(|ui| {
                let why = if !cx.elevated { "Needs Administrator." } else { "See the line above." };
                if !cx.autostart_on {
                    let can = cx.elevated && cx.autostart_block.is_none();
                    let a = Action::SetAutostart(true);
                    if ui.add_enabled(can, egui::Button::new(egui::RichText::new("TURN ON").monospace().size(theme::FS_SM)))
                        .on_hover_text(a.detail()).on_disabled_hover_text(why).clicked() {
                        self.confirm = Some(a);
                    }
                }
                if cx.autostart_exists {
                    let a = Action::SetAutostart(false);
                    if ui.add_enabled(cx.elevated, egui::Button::new(egui::RichText::new("TURN OFF").monospace().size(theme::FS_SM)))
                        .on_hover_text(a.detail()).on_disabled_hover_text(why).clicked() {
                        out.push(AcRequest::Run(a));
                    }
                }
            });
            if self.confirm == Some(Action::SetAutostart(true)) {
                ui.label(egui::RichText::new(Action::SetAutostart(true).detail()).monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                ui.horizontal(|ui| {
                    if ui.button(egui::RichText::new("YES \u{2014} start it with Windows").monospace().size(theme::FS_SM).color(theme::SEV_CRITICAL)).clicked() {
                        out.push(AcRequest::Run(Action::SetAutostart(true)));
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

            section(ui, "INTRO (WHEN THOUGHTSLAYER STARTS)");
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                for (id, label, tip) in [
                    ("full", "Full", "The whole intro every time ThoughtSlayer starts (about 3.5 s)."),
                    ("short", "Short", "The short intro every time (about 1 s)."),
                    ("off", "Off", "Straight to the window."),
                ] {
                    if theme::chip(ui, cx.intro_mode == id, label, None, None).on_hover_text(tip).clicked() && cx.intro_mode != id {
                        out.push(AcRequest::SetIntro(id));
                    }
                }
            });
            ui.label(egui::RichText::new("Any key or click skips it.")
                .font(theme::mono(theme::FS_XS)).color(theme::COLOR_TEXT_DIM));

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
            ui.set_max_width((ui.available_width() - 8.0).clamp(240.0, 1100.0));
            for r in cx.history.recent() {
                theme::panel_with(ui, theme::panel_frame().inner_margin(egui::Margin::symmetric(16.0, 10.0)), theme::P_PHOSPHOR, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 12.0;
                        ui.label(egui::RichText::new(fmt_time(r.ts)).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_DIM));
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            ui.label(egui::RichText::new(&r.what).font(theme::strong(theme::FS_MD))
                                .color(if r.undone { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT }));
                            ui.label(egui::RichText::new(&r.outcome).font(theme::mono(theme::FS_SM))
                                .color(if r.ok { theme::EVIDENCE_POS } else { theme::SEV_HIGH }));
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if let Some(u) = &r.undo {
                                if r.undone {
                                    ui.label(theme::lbl("undone"));
                                } else if theme::button(ui, theme::Btn::Secondary, &format!("Undo: {}", u.label()), true, true).clicked() {
                                    out.push(AcRequest::Undo(r.id));
                                }
                            }
                        });
                    });
                });
                ui.add_space(6.0);
            }
        });
    }
}

// ── Board E pieces ─────────────────────────────────────────────────

/// What an action is like to take (board E's small outlined tags).
#[derive(Clone, Copy, PartialEq)]
enum Tag { Safe, Undoable, AsksFirst, NeedsAdmin }

impl Tag {
    fn word(self) -> &'static str {
        match self { Tag::Safe => "SAFE", Tag::Undoable => "UNDOABLE", Tag::AsksFirst => "ASKS FIRST", Tag::NeedsAdmin => "NEEDS ADMIN" }
    }
    fn color(self) -> egui::Color32 {
        match self { Tag::Safe | Tag::Undoable => theme::COLOR_FRIEND, Tag::AsksFirst => theme::SEV_MEDIUM, Tag::NeedsAdmin => theme::COLOR_TEXT_DIM }
    }
}

fn action_tag(a: &Action, elevated: bool) -> Tag {
    if needs_admin(a) && !elevated { return Tag::NeedsAdmin; }
    match a.risk() { Risk::Safe => Tag::Safe, Risk::Undoable => Tag::Undoable, Risk::Confirm => Tag::AsksFirst }
}

fn tag_width(ui: &egui::Ui, t: Tag) -> f32 {
    theme::spaced(ui.painter(), t.word(), theme::strong(10.0), t.color(), 1.0).size().x + 14.0
}

fn tag(ui: &mut egui::Ui, t: Tag) -> egui::Response {
    let g = theme::spaced(ui.painter(), t.word(), theme::strong(10.0), t.color(), 1.0);
    let (r, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 14.0, 20.0), egui::Sense::hover());
    ui.painter().rect_stroke(r.shrink(0.5), 3.0, egui::Stroke::new(1.0_f32, t.color().gamma_multiply(0.4)));
    ui.painter().galley(r.center() - g.size() / 2.0, g, t.color());
    resp
}

/// Board E's big primary button (44 px, 13 px type).
fn big_button(ui: &mut egui::Ui, label: &str, enabled: bool) -> egui::Response {
    let g = theme::spaced(ui.painter(), &label.to_uppercase(), theme::strong(13.0), theme::COLOR_INK, 1.0);
    let sense = if enabled { egui::Sense::click() } else { egui::Sense::hover() };
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(g.size().x + 40.0, 44.0), sense);
    let p = ui.painter();
    let dim = if enabled { 1.0 } else { 0.42 };
    let hov = enabled && resp.hovered();
    if hov { p.rect_filled(rect.expand(4.0), 8.0, theme::COLOR_GOLD_BRIGHT.gamma_multiply(0.12)); }
    p.rect_filled(rect.translate(egui::vec2(-1.5, 0.0)), 4.0, theme::P_FRINGE_RED.gamma_multiply(dim));
    p.rect_filled(rect.translate(egui::vec2(1.5, 0.0)), 4.0, theme::P_FRINGE_CYAN.gamma_multiply(dim));
    p.rect_filled(rect, 4.0, (if hov { theme::COLOR_GOLD_BRIGHT } else { theme::P_PHOSPHOR }).gamma_multiply(dim));
    p.galley(rect.center() - g.size() / 2.0, g, theme::COLOR_INK);
    if enabled { resp.on_hover_cursor(egui::CursorIcon::PointingHand) } else { resp }
}

/// The recommended action's button words ("Freeze ExampleApp.exe").
fn rec_label(a: &Action) -> String {
    match a { Action::Freeze { name, .. } => format!("Freeze {}", name), other => other.label() }
}

/// A section label with the fading tick rule after it.
fn section_rule(ui: &mut egui::Ui, title: &str) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 12.0;
        ui.label(theme::lbl(title));
        let w = ui.available_width();
        if w > 20.0 {
            let (r, _) = ui.allocate_exact_size(egui::vec2(w, 7.0), egui::Sense::hover());
            theme::paint_rule(ui.painter(), r);
        }
    });
}

/// "Adds a rule. Undo …" → "Adds a rule."
fn first_sentence(s: &str) -> String {
    match s.find(". ") { Some(i) => s[..=i].to_string(), None => s.to_string() }
}

/// "6 min ago" / "since start" for a case.
/// When the case last changed. Alert and frozen cases keep an id in
/// `fresh` (for dismissals), not a time: read their time from the evidence.
fn case_ago(c: &Case, now: f64) -> String {
    if c.source != CaseSource::System && c.fresh >= 1.0e9 { return crate::core::evidence::age_text(now - c.fresh); }
    match c.source {
        CaseSource::System => "since start".into(),
        // Evidence lines read "15:02:11  message", newest first.
        CaseSource::Alert => c.evidence.first().and_then(|l| l.split_once("  "))
            .filter(|(t, _)| t.len() == 8 && t.as_bytes()[2] == b':')
            .map(|(t, _)| format!("at {}", &t[..5])).unwrap_or_default(),
        CaseSource::Frozen => "frozen".into(),
        _ => String::new(),
    }
}

/// "15:02" today, "Mon" this week, else "12 Sep".
fn short_when(ts: f64, now: f64) -> String {
    use chrono::{Local, TimeZone};
    let (Some(d), Some(n)) = (Local.timestamp_opt(ts as i64, 0).single(), Local.timestamp_opt(now as i64, 0).single()) else { return String::new() };
    let days = (n.date_naive() - d.date_naive()).num_days();
    if days == 0 { d.format("%H:%M").to_string() } else if days < 7 { d.format("%a").to_string() } else { d.format("%-d %b").to_string() }
}

fn dashed(p: &egui::Painter, xs: egui::Rangef, y: f32) {
    let mut x = xs.min;
    while x < xs.max {
        p.hline(x..=(x + 3.0).min(xs.max), y, egui::Stroke::new(1.0_f32, theme::P_PHOSPHOR.gamma_multiply(0.12)));
        x += 6.0;
    }
}

/// The history button's one word for an undo.
fn undo_verb(u: &action_center::UndoOp) -> &'static str {
    use action_center::UndoOp as U;
    match u {
        U::Unblock(_) | U::UnblockProgram { .. } => "Unblock",
        U::Block(_) | U::BlockProgram { .. } => "Block",
        U::Thaw { .. } => "Thaw",
        U::SetHostnameLookups(true) | U::SetAutostart(true) => "Turn on",
        U::SetHostnameLookups(false) | U::SetAutostart(false) => "Turn off",
        U::OpenDoor { .. } => "Reopen",
        U::CloseDoor { .. } => "Close",
        U::Restore { .. } => "Put back",
        _ => "Undo",
    }
}

/// One card in the ranked queue (board E's `.qi`).
fn queue_card(ui: &mut egui::Ui, c: &Case, sel: bool, now: f64) -> egui::Response {
    let w = ui.available_width();
    let id = ui.id().with(("qi", &c.id));
    let hovered = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let fill = if sel { egui::Color32::from_rgb(37, 31, 12) } else { egui::Color32::from_rgb(11, 9, 6) };
    let edge = if sel { theme::COLOR_GOLD_BRIGHT } else if hovered { theme::COLOR_HAIR_2 } else { theme::COLOR_HAIR };
    let inner = egui::Frame::none().fill(fill).rounding(4.0).stroke(egui::Stroke::new(1.0_f32, edge))
        .inner_margin(egui::Margin::same(14.0)).show(ui, |ui| {
            ui.set_width(w - 30.0);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                theme::sev_tag(ui, c.concern.short(), concern_color(c.concern));
                ui.label(theme::lbl(&source_label(c)));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(egui::RichText::new(case_ago(c, now)).font(theme::mono(theme::FS_XS)).color(theme::COLOR_TEXT_DIM));
                });
            });
            let mut job = egui::text::LayoutJob::default();
            job.append(&c.title, 0.0, egui::TextFormat { font_id: theme::strong(14.0), color: theme::COLOR_TEXT, line_height: Some(19.0), ..Default::default() });
            job.wrap.max_width = w - 30.0;
            job.wrap.max_rows = 3;
            ui.label(job);
            let sub = c.evidence.first().cloned()
                .or_else(|| field_guide::get(c.guide).map(|e| e.plain.to_string())).unwrap_or_default();
            if !sub.is_empty() {
                let mut job = egui::text::LayoutJob::default();
                job.append(&sub, 0.0, egui::TextFormat { font_id: theme::mono(theme::FS_SM), color: theme::COLOR_TEXT_2, ..Default::default() });
                job.wrap.max_width = w - 30.0;
                job.wrap.max_rows = 2;
                ui.label(job);
            }
        });
    let r = inner.response.rect;
    if sel { ui.painter().rect_stroke(r.expand(1.0), 5.0, egui::Stroke::new(1.0_f32, theme::COLOR_GOLD_BRIGHT.gamma_multiply(0.25))); }
    crate::ui::crt::plate_note_rect(ui.ctx(), r);
    let resp = ui.interact(r, id.with("hit"), egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.hovered() != hovered {
        ui.ctx().data_mut(|d| d.insert_temp(id, resp.hovered()));
        ui.ctx().request_repaint();
    }
    resp
}

fn fmt_time(ts: f64) -> String {
    use chrono::{Local, TimeZone};
    match Local.timestamp_opt(ts as i64, 0).single() {
        Some(dt) if dt.date_naive() == Local::now().date_naive() => dt.format("%H:%M:%S").to_string(),
        Some(dt) => dt.format("%m-%d %H:%M").to_string(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::action_center::{build_cases, AlertInput, FrozenInput, SystemState};

    #[test]
    fn a_case_says_when_it_happened_not_since_start() {
        let sys = SystemState { elevated: true, etw: true, etw_bytes: true };
        let alerts = vec![AlertInput { id: 3, time: "14:05:09".into(), message: "[T1571] BASELINE: app.exe \u{2192} new remote port 4444".into(),
                                       guide: "baseline", ip: None, exe: Some("app.exe".into()) }];
        let c = build_cases(&[], &[], &alerts, &[], &[], sys);
        assert_eq!(case_ago(&c[0], 2.0e9), "at 14:05");
        let fz = FrozenInput { pid: 42, name: "a.exe".into(), path: String::new(), remaining: "until you thaw it".into(),
                               since: "12:00".into(), suspended: true, jailed: false };
        let c = build_cases(&[], &[], &[], &[], &[fz], sys);
        assert_eq!(case_ago(&c[0], 2.0e9), "frozen");
        let c = build_cases(&[], &[], &[], &[], &[], SystemState { elevated: false, etw: true, etw_bytes: true });
        assert_eq!(case_ago(&c[0], 2.0e9), "since start");
    }
}
