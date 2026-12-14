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
        // Wraps like the marked text below (a plain label in a horizontal
        // row doesn't, and a long line pushed the page's right column off).
        ui.add(egui::Label::new(egui::RichText::new(text).font(font).color(color)).wrap());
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
                ui.label(egui::RichText::new(format!("{} \u{2014} {}", e.term, e.name)).font(theme::strong(theme::FS_SM)).color(theme::COLOR_GOLD_BRIGHT));
                ui.label(egui::RichText::new(e.plain).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT));
                ui.label(egui::RichText::new("Click to open it in the Field Guide").font(theme::mono(theme::FS_XS)).color(theme::COLOR_TEXT_DIM));
            });
            if hit.clicked() { clicked = Some(id); }
        }
    }
    clicked
}

fn short_label(c: Category) -> &'static str {
    match c {
        Category::Verdict => "Verdicts", Category::Detection => "Detections", Category::Program => "Programs", Category::Defense => "Defenses",
        Category::Network => "Network", Category::State => "States", Category::System => "Terms",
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
                if theme::button(ui, theme::Btn::Secondary, &format!("\u{2190} Back to {}", label.to_lowercase()), true, true)
                    .on_hover_text("Return to where you were (F1)").clicked() {
                    out.push(GuideOutput::Back);
                }
                ui.add_space(10.0);
            }
            ui.label(egui::RichText::new("FIELD GUIDE").font(theme::display(theme::FS_HERO)).color(theme::COLOR_GOLD_BRIGHT));
            ui.label(egui::RichText::new("what everything on screen means, in plain words")
                .font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_DIM));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if theme::button(ui, theme::Btn::Secondary, "Export printable guide", true, true)
                    .on_hover_text("Save the whole guide as one HTML page in the data folder \u{2014} read it offline, print it, or hand it to an inspector")
                    .clicked() {
                    out.push(GuideOutput::Export);
                }
                if let Some((note, ok)) = &self.export_note {
                    ui.label(egui::RichText::new(note).font(theme::mono(theme::FS_XS))
                        .color(if *ok { theme::COLOR_FRIEND } else { theme::SEV_HIGH }));
                }
            });
        });
        let (sep, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 9.0), egui::Sense::hover());
        ui.painter().hline(sep.x_range(), sep.center().y, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));

        let avail = ui.available_size();
        let list_w = (avail.x * 0.30).clamp(260.0, 380.0);
        let mut pick: Option<&'static str> = None;

        ui.horizontal_top(|ui| {
            // ── Left: search, categories, terms ───────────────────
            ui.allocate_ui_with_layout(egui::vec2(list_w, avail.y), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_width(list_w);
                theme::search_field(ui, "guide_search", &mut self.search, "search any word on screen\u{2026}", list_w, None);
                ui.add_space(8.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                    if theme::chip(ui, self.filter.is_none(), "All", None, None).clicked() { self.filter = None; }
                    for c in Category::ALL {
                        if theme::chip(ui, self.filter == Some(c), short_label(c), None, None).on_hover_text(c.blurb()).clicked() {
                            self.filter = if self.filter == Some(c) { None } else { Some(c) };
                        }
                    }
                });
                ui.add_space(6.0);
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
                                .font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_DIM));
                        }
                        for row in &rows {
                            let e = match row {
                                Row::Header(c) => {
                                    ui.add_space(10.0);
                                    theme::panel_head(ui, c.label(), Some(theme::P_PHOSPHOR));
                                    ui.add_space(2.0);
                                    continue;
                                }
                                Row::Term(e) => *e,
                            };
                            let sel = e.id == self.selected;
                            let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 24.0), egui::Sense::click());
                            let p = ui.painter();
                            if sel {
                                p.rect_filled(rect, 3.0, theme::COLOR_SELECTION);
                                p.rect_filled(egui::Rect::from_min_size(rect.min, egui::vec2(2.0, rect.height())), 0.0, theme::COLOR_GOLD_BRIGHT);
                            } else if resp.hovered() { p.rect_filled(rect, 3.0, theme::COLOR_PANEL_2); }
                            p.circle_filled(rect.left_center() + egui::vec2(12.0, 0.0), 3.5, concern_color(e.concern));
                            let term = p.layout_no_wrap(e.term.to_string(), theme::strong(theme::FS_MD),
                                if sel { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT });
                            let tw = term.size().x;
                            p.galley(egui::pos2(rect.left() + 24.0, rect.center().y - term.size().y / 2.0), term, theme::COLOR_TEXT);
                            let room = rect.width() - tw - 36.0;
                            if room > 30.0 {
                                crate::ui::grid::cell_text(p, egui::Rect::from_min_max(
                                    egui::pos2(rect.left() + 24.0 + tw + 4.0, rect.top()), rect.right_bottom()),
                                    e.name, theme::COLOR_TEXT_DIM, theme::FS_SM, false, false);
                            }
                            if resp.clicked() { pick = Some(e.id); }
                            if sel && self.scroll_to_sel { resp.scroll_to_me(Some(egui::Align::Center)); }
                        }
                    });
            });
            self.scroll_to_sel = false;

            ui.add_space(18.0);

            // ── Right: the selected term ──────────────────────────
            // Its own vertical layout: a ScrollArea inherits its parent's
            // layout, and inside this row it would lay text out sideways.
            let Some(e) = field_guide::get(self.selected) else { return };
            ui.vertical(|ui| egui::ScrollArea::vertical()
                .id_source("guide_detail")
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // A comfortable reading measure (~100 characters), not the full width.
                    ui.set_max_width((ui.available_width() - 8.0).clamp(200.0, 860.0));
                    ui.add_space(4.0);
                    ui.label(theme::lbl(e.category.label()));
                    ui.label(egui::RichText::new(e.term).font(theme::display(theme::FS_DISPLAY_LG)).color(theme::COLOR_GOLD_BRIGHT));
                    ui.horizontal_wrapped(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        theme::sev_tag(ui, e.concern.short(), concern_color(e.concern));
                        ui.label(egui::RichText::new(e.name).font(theme::mono(theme::FS_LG)).color(theme::COLOR_TEXT_2));
                    });
                    ui.add_space(10.0);
                    ui.add(egui::Label::new(egui::RichText::new(e.plain).font(theme::mono(theme::FS_LG + 1.0)).color(theme::COLOR_TEXT)).wrap());
                    // U8: where this has really happened here — the bridge from
                    // the explanation back to the screen.
                    if let Some(s) = seen.filter(|s| !s.lines.is_empty()) {
                        ui.add_space(14.0);
                        let frame = theme::panel_frame().fill(theme::COLOR_PANEL_2).inner_margin(egui::Margin::symmetric(16.0, 12.0));
                        theme::panel_with(ui, frame, theme::COLOR_GOLD_BRIGHT, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(theme::lbl("\u{25C9} seen on your machine").color(theme::COLOR_GOLD_BRIGHT));
                                    if let Some(g) = &s.go {
                                        let label = match g {
                                            SeenGo::Place(p) => format!("go there: {} \u{2192}", p.label()),
                                            SeenGo::Program(n) => format!("go there: MONITOR \u{00B7} {} \u{2192}", n),
                                        };
                                        if theme::button(ui, theme::Btn::Quiet, &label, true, true).clicked() {
                                            out.push(match g {
                                                SeenGo::Place(p) => GuideOutput::Navigate(*p),
                                                SeenGo::Program(n) => GuideOutput::ShowProgram(n.clone()),
                                            });
                                        }
                                    }
                                });
                                for l in &s.lines {
                                    ui.label(egui::RichText::new(l).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT));
                                }
                            });
                    }
                    // Other entries' terms inside the text link to them (U9).
                    let mut section = |ui: &mut egui::Ui, title: &str, body: &str, col: egui::Color32| {
                        if body.is_empty() { return; }
                        ui.add_space(10.0);
                        theme::panel_head(ui, title, None);
                        ui.add_space(2.0);
                        if let Some(id) = glossary_text(ui, body, theme::FS_MD + 0.5, col, Some(e.id)) { pick = Some(id); }
                    };
                    section(ui, "WHAT IT MEANS", e.means, theme::COLOR_TEXT);
                    section(ui, "SHOULD I WORRY?", e.concern.answer(), concern_color(e.concern));
                    section(ui, "OFTEN HARMLESS WHEN", e.innocent, theme::COLOR_TEXT);
                    section(ui, "WHAT TO DO", e.todo, theme::COLOR_TEXT);
                    if !e.actions.is_empty() {
                        ui.add_space(10.0);
                        theme::panel_head(ui, "how", None);
                        for a in e.actions {
                            ui.horizontal_wrapped(|ui| {
                                ui.label(egui::RichText::new(format!("\u{25B8} {}", a.label())).font(theme::strong(theme::FS_SM)).color(theme::P_PHOSPHOR));
                                ui.label(egui::RichText::new(a.how_today()).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_2));
                            });
                        }
                    }
                    if !e.places.is_empty() {
                        ui.add_space(10.0);
                        theme::panel_head(ui, "where you'll see it", None);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(8.0, 8.0);
                            for p in e.places {
                                if theme::button(ui, theme::Btn::Secondary, &format!("{} \u{2192}", p.label()), true, true)
                                    .on_hover_text("Go there").clicked() {
                                    out.push(GuideOutput::Navigate(*p));
                                }
                            }
                        });
                    }
                    if !e.related.is_empty() {
                        ui.add_space(10.0);
                        theme::panel_head(ui, "see also", None);
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = egui::vec2(6.0, 6.0);
                            for r in e.related {
                                if let Some(re) = field_guide::get(r) {
                                    if theme::chip(ui, false, re.term, None, None)
                                        .on_hover_text(re.plain).clicked() {
                                        pick = Some(re.id);
                                    }
                                }
                            }
                        });
                    }
                    if !e.technical.is_empty() {
                        ui.add_space(10.0);
                        egui::CollapsingHeader::new(theme::lbl("technical detail").color(theme::P_PHOSPHOR))
                            .id_source(("guide_tech", e.id))
                            .default_open(false)
                            .show(ui, |ui| {
                                ui.add(egui::Label::new(egui::RichText::new(e.technical).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_2)).wrap());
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
