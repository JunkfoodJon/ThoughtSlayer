//! GUIDE page — the Field Guide browser, a top-level view: the step between
//! seeing (DASHBOARD / MONITOR / MAP) and acting (the Action Center).
//!
//! Left: search + category filter + every term. Right: the selected term in
//! plain words first (what it is, should I worry, often harmless when, what to
//! do, how), then where it appears and related terms as links, with the
//! technical detail one click deeper. Content comes from `core::field_guide`.

use eframe::egui;

use crate::core::field_guide::{self, Category, Concern, GuideEntry, Place};
use crate::ui::theme;

/// Requests the app carries out after rendering.
pub enum GuideOutput {
    /// Take the user to where this term appears.
    Navigate(Place),
    /// MONITOR, searched for this program (U8 "go there").
    ShowProgram(String),
    /// Write the printable guide to disk.
    Export,
    /// Return to where the user was before opening the guide.
    Back,
}

/// U8: the selected entry's real occurrences on this machine, gathered by
/// the app. Empty (None) for terms never seen here — nothing is padded.
#[derive(Debug, Clone, Default)]
pub struct SeenHere {
    pub lines: Vec<String>,
    /// Where "go there" leads.
    pub go:    Option<SeenGo>,
}

#[derive(Debug, Clone)]
pub enum SeenGo {
    Place(Place),
    Program(String),
}

pub struct FieldGuideView {
    search:        String,
    selected:      &'static str,
    filter:        Option<Category>,
    scroll_to_sel: bool,
    /// Result of the last export (shown under the list).
    pub export_note: Option<(String, bool)>,
}

impl Default for FieldGuideView {
    fn default() -> Self { Self::new() }
}

/// Color for a concern level (from the shared severity palette).
pub fn concern_color(c: Concern) -> egui::Color32 {
    match c {
        Concern::Info     => theme::COLOR_FRIEND,
        Concern::Low      => theme::COLOR_UNKNOWN,
        Concern::Medium   => theme::SEV_MEDIUM,
        Concern::High     => theme::SEV_HIGH,
        Concern::Critical => theme::SEV_CRITICAL,
    }
}

/// Short hover text for a term anywhere in the app: name, plain sentence,
/// the worry answer, and where to read more.
pub fn hover_text(e: &GuideEntry) -> String {
    format!("{} \u{2014} {}\n{}\nShould I worry? {}\n\n\u{1F4D6} More in the Field Guide (F1)",
        e.term, e.name, e.plain, e.concern.answer())
}

/// U9: text with the Field Guide's terms marked by a dotted phosphor
/// underline. Hover a term for its plain sentence; click it to open it.
/// Returns the entry clicked. Matches are cached per text (one scan per new
/// string, not per frame; bounded).
pub fn glossary_text(ui: &mut egui::Ui, text: &str, size: f32, color: egui::Color32, except: Option<&'static str>) -> Option<&'static str> {
    use std::collections::HashMap;
    use std::hash::{Hash, Hasher};
    thread_local! {
        static CACHE: std::cell::RefCell<HashMap<u64, Vec<(usize, usize, &'static str)>>> = std::cell::RefCell::new(HashMap::new());
    }
    let mut h = std::collections::hash_map::DefaultHasher::new();
    text.hash(&mut h);
    let key = h.finish();
    let matches = CACHE.with(|c| {
        let mut c = c.borrow_mut();
        if c.len() > 2048 { c.clear(); }
        c.entry(key).or_insert_with(|| field_guide::glossary_matches(text)).clone()
    });
    // The page's own term isn't marked on its own page.
    let matches: Vec<(usize, usize, &'static str)> = matches.into_iter().filter(|m| Some(m.2) != except).collect();
    let font = egui::FontId::monospace(size);
    if matches.is_empty() {
        ui.label(egui::RichText::new(text).font(font).color(color));
        return None;
    }
    let mut job = egui::text::LayoutJob::default();
    job.wrap.max_width = ui.available_width();
    let fmt = egui::TextFormat { font_id: font.clone(), color, ..Default::default() };
    job.append(text, 0.0, fmt);
    let galley = ui.fonts(|f| f.layout_job(job));
    let (rect, resp) = ui.allocate_exact_size(galley.size(), egui::Sense::hover());
    let painter = ui.painter();
    painter.galley(rect.min, galley.clone(), color);
    let pointer = resp.hover_pos();
    let mut clicked = None;
    for &(a, b, id) in &matches {
        // Byte offsets → character cursors → the term's box in the galley.
        let ca = text[..a].chars().count();
        let cb = ca + text[a..b].chars().count();
        let p0 = galley.pos_from_ccursor(egui::text::CCursor::new(ca));
        let p1 = galley.pos_from_ccursor(egui::text::CCursor::new(cb));
        // A term wrapped across two rows keeps only its first row's part.
        let x1 = if (p1.min.y - p0.min.y).abs() < 1.0 { p1.min.x } else { galley.rect.right() };
        let term_rect = egui::Rect::from_min_max(rect.min + p0.min.to_vec2(), egui::pos2(rect.min.x + x1, rect.min.y + p0.max.y));
        let mut x = term_rect.left();
        while x < term_rect.right() {
            painter.circle_filled(egui::pos2(x + 0.5, term_rect.bottom() + 0.5), 0.6, theme::P_PHOSPHOR.gamma_multiply(0.8));
            x += 3.0;
        }
        let hit = ui.interact(term_rect, ui.id().with(("glossary", key, a)), egui::Sense::click());
        if pointer.map_or(false, |p| term_rect.contains(p)) || hit.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if let Some(e) = field_guide::get(id) {
            let hit = hit.on_hover_ui(|ui| {
                ui.set_max_width(380.0);
                ui.label(egui::RichText::new(format!("{} \u{2014} {}", e.term, e.name)).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
                ui.label(egui::RichText::new(e.plain).monospace().size(theme::FS_XS + 0.5).color(theme::COLOR_TEXT));
                ui.label(egui::RichText::new("click: open in the Field Guide").monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
            });
            if hit.clicked() { clicked = Some(id); }
        }
    }
    clicked
}

fn short_label(c: Category) -> &'static str {
    match c {
        Category::Verdict => "VERDICTS", Category::Detection => "DETECTIONS", Category::Program => "PROGRAMS", Category::Defense => "DEFENSES",
        Category::Network => "NETWORK", Category::State => "STATES", Category::System => "TERMS",
    }
}

impl FieldGuideView {
    pub fn new() -> Self {
        Self { search: String::new(), selected: "verdict", filter: None, scroll_to_sel: false, export_note: None }
    }

    /// The entry on screen (the app gathers its "seen on your machine").
    pub fn selected(&self) -> &'static str { self.selected }

    /// Show `id` (clears search/filter so it's visible in the list).
    pub fn open(&mut self, id: &str) {
        if let Some(e) = field_guide::get(id) {
            self.selected = e.id;
            self.search.clear();
            self.filter = None;
            self.scroll_to_sel = true;
        }
    }

    /// `back` = name of the place the BACK button returns to (None: no button).
    pub fn show(&mut self, ui: &mut egui::Ui, back: Option<&str>, seen: Option<&SeenHere>) -> Vec<GuideOutput> {
        let mut out = Vec::new();

        // ── Top bar ──────────────────────────────────────────────
        ui.horizontal(|ui| {
            if let Some(label) = back {
                if ui.add(egui::Button::new(egui::RichText::new(format!("\u{2190} BACK TO {}", label))
                        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT))
                    .fill(theme::COLOR_HEADER))
                    .on_hover_text("Return to where you were (F1)").clicked() {
                    out.push(GuideOutput::Back);
                }
                ui.add_space(6.0);
            }
            ui.label(egui::RichText::new("FIELD GUIDE").monospace().size(theme::FS_LG).color(theme::P_PHOSPHOR).strong());
            ui.label(egui::RichText::new("what everything on screen means, in plain words")
                .monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.add(egui::Button::new(egui::RichText::new("EXPORT PRINTABLE GUIDE").monospace().size(theme::FS_XS)
                        .color(theme::COLOR_GOLD_BRIGHT))
                    .fill(theme::COLOR_HEADER))
                    .on_hover_text("Save the whole guide as one HTML page in the data folder \u{2014} read it offline, print it, or hand it to an inspector")
                    .clicked() {
                    out.push(GuideOutput::Export);
                }
                if let Some((note, ok)) = &self.export_note {
                    ui.label(egui::RichText::new(note).monospace().size(theme::FS_XS)
                        .color(if *ok { theme::COLOR_FRIEND } else { theme::SEV_HIGH }));
                }
            });
        });
        ui.separator();

        let avail = ui.available_size();
        let list_w = (avail.x * 0.30).clamp(240.0, 340.0);
        let mut pick: Option<&'static str> = None;

        ui.horizontal_top(|ui| {
            // ── Left: search, categories, terms ───────────────────
            ui.allocate_ui_with_layout(egui::vec2(list_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(list_w);
                ui.add(egui::TextEdit::singleline(&mut self.search)
                    .id(egui::Id::new("guide_search"))
                    .hint_text("search any word on screen\u{2026}")
                    .font(egui::TextStyle::Monospace)
                    .desired_width(list_w));
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(3.0, 3.0);
                    let chip = |ui: &mut egui::Ui, on: bool, label: &str| {
                        ui.add(egui::Button::new(egui::RichText::new(label).monospace().size(theme::FS_XS)
                                .color(if on { egui::Color32::from_rgb(12, 12, 8) } else { theme::COLOR_TEXT }))
                            .fill(if on { theme::P_PHOSPHOR } else { theme::COLOR_HEADER })
                            .small()).clicked()
                    };
                    if chip(ui, self.filter.is_none(), "ALL") { self.filter = None; }
                    for c in Category::ALL {
                        if chip(ui, self.filter == Some(c), short_label(c)) {
                            self.filter = if self.filter == Some(c) { None } else { Some(c) };
                        }
                    }
                });
                ui.add_space(2.0);
                enum Row { Header(Category), Term(&'static GuideEntry) }
                let searching = !self.search.trim().is_empty();
                let rows: Vec<Row> = if searching {
                    field_guide::search(&self.search).into_iter().map(Row::Term).collect()
                } else {
                    let mut v = Vec::new();
                    for c in Category::ALL {
                        if self.filter.map_or(false, |f| f != c) { continue; }
                        v.push(Row::Header(c));
                        v.extend(field_guide::ENTRIES.iter().filter(|e| e.category == c).map(Row::Term));
                    }
                    v
                };
                egui::ScrollArea::vertical()
                    .id_source("guide_list")
                    .auto_shrink([false, false])
                    .max_height(ui.available_height())
                    .show(ui, |ui| {
                        if searching && rows.is_empty() {
                            ui.label(egui::RichText::new("No match \u{2014} try a shorter word.")
                                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        }
                        for row in &rows {
                            let e = match row {
                                Row::Header(c) => {
                                    ui.add_space(4.0);
                                    ui.label(egui::RichText::new(c.label().to_uppercase()).monospace()
                                        .size(theme::FS_XS).color(theme::COLOR_GOLD))
                                        .on_hover_text(c.blurb());
                                    continue;
                                }
                                Row::Term(e) => *e,
                            };
                            let sel = e.id == self.selected;
                            let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 18.0), egui::Sense::click());
                            let p = ui.painter();
                            if sel { p.rect_filled(rect, 2.0, theme::COLOR_SELECTION); }
                            else if resp.hovered() { p.rect_filled(rect, 2.0, theme::COLOR_RULE); }
                            p.circle_filled(rect.left_center() + egui::vec2(7.0, 0.0), 3.0, concern_color(e.concern));
                            let term = p.layout_no_wrap(e.term.to_string(), egui::FontId::monospace(theme::FS_SM),
                                if sel { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT });
                            let tw = term.size().x;
                            p.galley(egui::pos2(rect.left() + 16.0, rect.center().y - term.size().y / 2.0), term, theme::COLOR_TEXT);
                            let room = rect.width() - tw - 28.0;
                            if room > 30.0 {
                                crate::ui::grid::cell_text(p, egui::Rect::from_min_max(
                                    egui::pos2(rect.left() + 16.0 + tw + 2.0, rect.top()), rect.right_bottom()),
                                    e.name, theme::COLOR_TEXT_DIM, theme::FS_XS, false, false);
                            }
                            if resp.clicked() { pick = Some(e.id); }
                            if sel && self.scroll_to_sel { resp.scroll_to_me(Some(egui::Align::Center)); }
                        }
                    });
            });
            self.scroll_to_sel = false;

            ui.separator();

            // ── Right: the selected term ──────────────────────────
            // Its own vertical layout: a ScrollArea inherits its parent's
            // layout, and inside this row it would lay text out sideways.
            let Some(e) = field_guide::get(self.selected) else { return };
            ui.vertical(|ui| egui::ScrollArea::vertical()
                .id_source("guide_detail")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // A comfortable reading measure (~100 characters), not the full width.
                    ui.set_max_width((ui.available_width() - 8.0).clamp(200.0, 820.0));
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(e.term).monospace().size(theme::FS_LG + 3.0).color(theme::COLOR_GOLD_BRIGHT).strong());
                        ui.label(egui::RichText::new(format!("\u{2014} {}", e.name)).monospace().size(theme::FS_MD).color(theme::COLOR_TEXT_DIM));
                        ui.label(egui::RichText::new(format!(" {} ", e.concern.short())).monospace().size(theme::FS_XS)
                            .color(egui::Color32::from_rgb(10, 10, 8)).background_color(concern_color(e.concern)));
                    });
                    ui.add_space(4.0);
                    ui.label(egui::RichText::new(e.plain).monospace().size(theme::FS_LG).color(theme::COLOR_TEXT));
                    // U8: where this has really happened here — the bridge from
                    // the explanation back to the screen.
                    if let Some(s) = seen.filter(|s| !s.lines.is_empty()) {
                        ui.add_space(6.0);
                        egui::Frame::default().fill(theme::COLOR_GROUP_BG)
                            .stroke(egui::Stroke::new(1.0_f32, theme::COLOR_GROUP_RULE))
                            .inner_margin(egui::Margin::symmetric(8.0, 5.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(egui::RichText::new("\u{25C9} SEEN ON YOUR MACHINE").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD_BRIGHT));
                                    if let Some(g) = &s.go {
                                        let label = match g {
                                            SeenGo::Place(p) => format!("go there: {} \u{2192}", p.label()),
                                            SeenGo::Program(n) => format!("go there: MONITOR \u{00B7} {} \u{2192}", n),
                                        };
                                        if ui.small_button(egui::RichText::new(label).monospace().size(theme::FS_XS)).clicked() {
                                            out.push(match g {
                                                SeenGo::Place(p) => GuideOutput::Navigate(*p),
                                                SeenGo::Program(n) => GuideOutput::ShowProgram(n.clone()),
                                            });
                                        }
                                    }
                                });
                                for l in &s.lines {
                                    ui.label(egui::RichText::new(l).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                                }
                            });
                    }
                    // Other entries' terms inside the text link to them (U9).
                    let mut section = |ui: &mut egui::Ui, title: &str, body: &str, col: egui::Color32| {
                        if body.is_empty() { return; }
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new(title).monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
                        if let Some(id) = glossary_text(ui, body, theme::FS_MD, col, Some(e.id)) { pick = Some(id); }
                    };
                    section(ui, "WHAT IT MEANS", e.means, theme::COLOR_TEXT);
                    section(ui, "SHOULD I WORRY?", e.concern.answer(), concern_color(e.concern));
                    section(ui, "OFTEN HARMLESS WHEN", e.innocent, theme::COLOR_TEXT);
                    section(ui, "WHAT TO DO", e.todo, theme::COLOR_TEXT);
                    if !e.actions.is_empty() {
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new("HOW").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
                        for a in e.actions {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(egui::RichText::new(format!("\u{25B8} {}", a.label())).monospace()
                                    .size(theme::FS_SM).color(theme::P_PHOSPHOR));
                                ui.label(egui::RichText::new(a.how_today()).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                            });
                        }
                    }
                    if !e.places.is_empty() {
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new("WHERE YOU'LL SEE IT").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
                        ui.horizontal_wrapped(|ui| {
                            for p in e.places {
                                if ui.small_button(egui::RichText::new(format!("{} \u{2192}", p.label())).monospace().size(theme::FS_XS))
                                    .on_hover_text("Go there").clicked() {
                                    out.push(GuideOutput::Navigate(*p));
                                }
                            }
                        });
                    }
                    if !e.related.is_empty() {
                        ui.add_space(6.0);
                        ui.label(egui::RichText::new("SEE ALSO").monospace().size(theme::FS_XS).color(theme::COLOR_GOLD));
                        ui.horizontal_wrapped(|ui| {
                            for r in e.related {
                                if let Some(re) = field_guide::get(r) {
                                    if ui.small_button(egui::RichText::new(re.term).monospace().size(theme::FS_XS)
                                            .color(concern_color(re.concern)))
                                        .on_hover_text(re.plain).clicked() {
                                        pick = Some(re.id);
                                    }
                                }
                            }
                        });
                    }
                    if !e.technical.is_empty() {
                        ui.add_space(6.0);
                        egui::CollapsingHeader::new(egui::RichText::new("TECHNICAL DETAIL").monospace()
                                .size(theme::FS_XS).color(theme::COLOR_GOLD))
                            .id_source(("guide_tech", e.id))
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.label(egui::RichText::new(e.technical).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT_DIM));
                            });
                    }
                    ui.add_space(8.0);
                }));
        });

        if let Some(id) = pick {
            self.selected = id;
            self.scroll_to_sel = true;
        }
        out
    }
}
