//! Command palette (Ctrl K): one box that finds a program, an address, a
//! view, a Field Guide entry or an action, and runs it. Every command the old
//! toolbar carried lives here too, so nothing is more than a few keys away.

use eframe::egui;

use crate::ui::theme;

/// Result groups, in the order they are listed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Group { Actions, Programs, Addresses, Views, Guide }

impl Group {
    fn label(self) -> &'static str {
        match self {
            Group::Actions => "Actions", Group::Programs => "Programs", Group::Addresses => "Addresses",
            Group::Views => "Views", Group::Guide => "Guide",
        }
    }
}

/// What a row shows at its left edge.
#[derive(Clone, Copy, Debug)]
pub enum Glyph { Mark(theme::Mark), Text(&'static str, egui::Color32) }

#[derive(Clone, Debug)]
pub struct Item<T> {
    pub group: Group,
    pub glyph: Glyph,
    pub label: String,
    /// Dim detail after the label ("· undoable", "· Foe · 9 conversations").
    pub sub: String,
    /// Where it goes or its key ("Monitor", "F1").
    pub hint: String,
    /// Extra words it answers to.
    pub keys: String,
    pub cmd: T,
    /// What Tab opens ("open details"); None = the same as Enter.
    pub details: Option<T>,
}

#[derive(Default)]
pub struct Palette {
    open: bool,
    query: String,
    active: usize,
    focus: bool,
}

const MAX_ROWS: usize = 40;

impl Palette {
    pub fn is_open(&self) -> bool { self.open }

    pub fn toggle(&mut self) {
        if self.open { self.close() } else { self.open_with("") }
    }

    pub fn open_with(&mut self, q: &str) {
        self.open = true;
        self.query = q.to_string();
        self.active = 0;
        self.focus = true;
    }

    pub fn close(&mut self) { self.open = false; }

    /// The current query, lower-case words (for the app to build matching
    /// program / address rows without listing every one).
    pub fn words(&self) -> Vec<String> {
        self.query.to_lowercase().split_whitespace().map(str::to_string).collect()
    }

    /// Draw the palette over everything; returns the command picked this frame.
    pub fn show<T: Clone>(&mut self, ctx: &egui::Context, items: &[Item<T>]) -> Option<T> {
        if !self.open { return None; }
        let words = self.words();
        let mut hits: Vec<&Item<T>> = items.iter().filter(|it| {
            let hay = format!("{} {} {}", it.label, it.sub, it.keys).to_lowercase();
            words.iter().all(|w| hay.contains(w.as_str()))
        }).collect();
        hits.sort_by_key(|it| it.group);
        hits.truncate(MAX_ROWS);
        if self.active >= hits.len() { self.active = hits.len().saturating_sub(1); }

        // Keys first, so the text box never sees the arrows.
        let (down, up, enter, esc, tab) = ctx.input_mut(|i| (
            i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowDown),
            i.consume_key(egui::Modifiers::NONE, egui::Key::ArrowUp),
            i.consume_key(egui::Modifiers::NONE, egui::Key::Enter),
            i.consume_key(egui::Modifiers::NONE, egui::Key::Escape),
            i.consume_key(egui::Modifiers::NONE, egui::Key::Tab),
        ));
        if down && !hits.is_empty() { self.active = (self.active + 1).min(hits.len() - 1); }
        if up { self.active = self.active.saturating_sub(1); }
        if esc { self.close(); return None; }
        let mut picked: Option<T> = None;
        if enter { if let Some(it) = hits.get(self.active) { picked = Some(it.cmd.clone()); } }
        if tab { if let Some(it) = hits.get(self.active) { picked = Some(it.details.clone().unwrap_or_else(|| it.cmd.clone())); } }

        // Dim the app behind; a click outside closes.
        let screen = ctx.screen_rect();
        let mut close = false;
        egui::Area::new(egui::Id::new("palette_scrim"))
            .order(egui::Order::Foreground)
            .fixed_pos(screen.min)
            .show(ctx, |ui| {
                let r = ui.allocate_rect(screen, egui::Sense::click());
                ui.painter().rect_filled(screen, 0.0, egui::Color32::from_rgba_premultiplied(2, 2, 1, 184));
                if r.clicked() { close = true; }
            });

        let w = 660.0_f32.min(screen.width() - 32.0);
        let pos = egui::pos2(screen.center().x - w / 2.0, screen.top() + theme::TITLE_BAR_HEIGHT + 10.0);
        egui::Area::new(egui::Id::new("palette"))
            .order(egui::Order::Foreground)
            .fixed_pos(pos)
            .show(ctx, |ui| {
                ui.set_width(w);
                let frame = theme::panel_frame().inner_margin(egui::Margin::same(0.0))
                    .shadow(egui::epaint::Shadow { offset: egui::vec2(0.0, 18.0), blur: 50.0, spread: 0.0,
                        color: egui::Color32::from_black_alpha(180) });
                theme::panel_with(ui, frame, theme::P_PHOSPHOR, |ui| {
                    ui.set_width(w);
                    ui.spacing_mut().item_spacing = egui::vec2(0.0, 0.0);
                    // The query.
                    let (hrect, _) = ui.allocate_exact_size(egui::vec2(w, 56.0), egui::Sense::hover());
                    let p = ui.painter().clone();
                    let ic = egui::pos2(hrect.left() + 25.0, hrect.center().y);
                    p.circle_stroke(ic - egui::vec2(1.5, 1.5), 6.0, egui::Stroke::new(1.8_f32, theme::P_PHOSPHOR));
                    p.line_segment([ic + egui::vec2(3.0, 3.0), ic + egui::vec2(8.0, 8.0)], egui::Stroke::new(1.8_f32, theme::P_PHOSPHOR));
                    let esc_g = p.layout_no_wrap("Esc".into(), theme::mono(theme::FS_XS - 1.0), theme::COLOR_TEXT_2);
                    let esc_r = egui::Rect::from_min_size(egui::pos2(hrect.right() - 16.0 - esc_g.size().x - 10.0,
                        hrect.center().y - (esc_g.size().y + 5.0) / 2.0), esc_g.size() + egui::vec2(10.0, 5.0));
                    theme::paint_kbd(&p, esc_r, esc_g);
                    let te_rect = egui::Rect::from_min_max(egui::pos2(hrect.left() + 46.0, hrect.top() + 14.0),
                        egui::pos2(esc_r.left() - 12.0, hrect.bottom() - 14.0));
                    let before = self.query.clone();
                    let te = ui.put(te_rect, egui::TextEdit::singleline(&mut self.query)
                        .id(egui::Id::new("palette_query"))
                        .frame(false)
                        .font(theme::mono(16.0))
                        .text_color(theme::COLOR_TEXT)
                        .hint_text(egui::RichText::new("Type a program, address, action or word\u{2026}")
                            .font(theme::mono(16.0)).color(theme::COLOR_TEXT_DIM))
                        .desired_width(te_rect.width()));
                    if self.focus { te.request_focus(); self.focus = false; }
                    if self.query != before { self.active = 0; }
                    p.hline(hrect.x_range(), hrect.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));

                    // Results.
                    egui::ScrollArea::vertical().id_source("palette_scroll").max_height(360.0)
                        .auto_shrink([false, true]).show(ui, |ui| {
                        ui.add_space(8.0);
                        if hits.is_empty() {
                            ui.horizontal(|ui| {
                                ui.add_space(20.0);
                                ui.label(egui::RichText::new("Nothing matches. Try a program name, an address, or a word like \u{201C}block\u{201D}.")
                                    .font(theme::mono(theme::FS_MD)).color(theme::COLOR_TEXT_2));
                            });
                            ui.add_space(14.0);
                        }
                        let mut last: Option<Group> = None;
                        for (i, it) in hits.iter().enumerate() {
                            if last != Some(it.group) {
                                ui.add_space(if last.is_some() { 6.0 } else { 0.0 });
                                ui.horizontal(|ui| { ui.add_space(20.0); ui.label(theme::lbl(it.group.label())); });
                                ui.add_space(4.0);
                                last = Some(it.group);
                            }
                            let (r, resp) = ui.allocate_exact_size(egui::vec2(w, 40.0), egui::Sense::click());
                            let row = r.shrink2(egui::vec2(8.0, 1.0));
                            let on = i == self.active;
                            let p = ui.painter();
                            if on {
                                p.rect_filled(row, 3.0, theme::P_PHOSPHOR.gamma_multiply(0.15));
                                p.rect_filled(egui::Rect::from_min_size(row.min, egui::vec2(2.0, row.height())), 0.0, theme::COLOR_GOLD_BRIGHT);
                                ui.scroll_to_rect(r, None);
                            } else if resp.hovered() {
                                p.rect_filled(row, 4.0, theme::COLOR_PANEL_2);
                            }
                            let gc = egui::pos2(row.left() + 22.0, row.center().y);
                            match it.glyph {
                                Glyph::Mark(m) => theme::paint_mark(p, gc, 8.0, m, m.ink()),
                                Glyph::Text(t, c) => { p.text(gc, egui::Align2::CENTER_CENTER, t, theme::mono(theme::FS_LG), c); }
                            }
                            let hint_g = p.layout_no_wrap(it.hint.clone(), theme::mono(theme::FS_XS), theme::COLOR_TEXT_DIM);
                            let hx = row.right() - 12.0 - hint_g.size().x;
                            p.galley(egui::pos2(hx, row.center().y - hint_g.size().y / 2.0), hint_g, theme::COLOR_TEXT_DIM);
                            let mut job = egui::text::LayoutJob::default();
                            // What you typed, lit in the label (board F).
                            let base = if on { theme::COLOR_GOLD_BRIGHT } else { theme::COLOR_TEXT };
                            for (seg, hit) in split_matches(&it.label, &words) {
                                job.append(&seg, 0.0, egui::TextFormat { font_id: theme::mono(theme::FS_MD),
                                    color: if hit { theme::COLOR_GOLD_BRIGHT } else { base },
                                    underline: if hit { egui::Stroke::new(1.0_f32, theme::COLOR_GOLD_BRIGHT) } else { egui::Stroke::NONE },
                                    ..Default::default() });
                            }
                            if !it.sub.is_empty() {
                                job.append(&format!(" {}", it.sub), 0.0, egui::TextFormat { font_id: theme::mono(theme::FS_MD),
                                    color: theme::COLOR_TEXT_DIM, ..Default::default() });
                            }
                            job.wrap = egui::text::TextWrapping::truncate_at_width((hx - row.left() - 52.0).max(40.0));
                            let g = p.layout_job(job);
                            p.galley(egui::pos2(row.left() + 40.0, row.center().y - g.size().y / 2.0), g, theme::COLOR_TEXT);
                            if resp.hovered() && ui.input(|i| i.pointer.delta().length_sq() > 0.0) { self.active = i; }
                            if resp.clicked() { picked = Some(it.cmd.clone()); }
                        }
                        ui.add_space(8.0);
                    });

                    // Footer: the keys.
                    let (frect, _) = ui.allocate_exact_size(egui::vec2(w, 38.0), egui::Sense::hover());
                    let p = ui.painter();
                    p.hline(frect.x_range(), frect.top() + 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));
                    let mut x = frect.left() + 16.0;
                    for (keys, what) in [(&["\u{2191}", "\u{2193}"][..], "choose"), (&["Enter"][..], "run"), (&["Tab"][..], "open details")] {
                        for k in keys {
                            let g = p.layout_no_wrap(k.to_string(), theme::mono(theme::FS_XS - 1.0), theme::COLOR_TEXT_2);
                            let r = egui::Rect::from_min_size(egui::pos2(x, frect.center().y - (g.size().y + 5.0) / 2.0), g.size() + egui::vec2(10.0, 5.0));
                            x = r.right() + 4.0;
                            theme::paint_kbd(p, r, g);
                        }
                        let g = p.layout_no_wrap(what.to_string(), theme::mono(theme::FS_XS), theme::COLOR_TEXT_DIM);
                        p.galley(egui::pos2(x + 2.0, frect.center().y - g.size().y / 2.0), g, theme::COLOR_TEXT_DIM);
                        x += 2.0 + p.layout_no_wrap(what.to_string(), theme::mono(theme::FS_XS), theme::COLOR_TEXT_DIM).size().x + 16.0;
                    }
                    if let Some(it) = hits.get(self.active) {
                        p.text(egui::pos2(frect.right() - 16.0, frect.center().y), egui::Align2::RIGHT_CENTER,
                            &it.label, theme::mono(theme::FS_XS), theme::COLOR_TEXT_DIM);
                    }
                });
            });
        if close && picked.is_none() { self.close(); }
        if picked.is_some() { self.close(); }
        picked
    }
}

/// Split `label` into runs, marking where any typed word matches (any case).
fn split_matches(label: &str, words: &[String]) -> Vec<(String, bool)> {
    let lower = label.to_lowercase();
    if lower.len() != label.len() || words.is_empty() { return vec![(label.to_string(), false)]; }
    let mut hit = vec![false; label.len()];
    for w in words.iter().filter(|w| !w.is_empty()) {
        let mut from = 0;
        while let Some(i) = lower[from..].find(w.as_str()) {
            let a = from + i;
            for h in hit.iter_mut().skip(a).take(w.len()) { *h = true; }
            from = a + w.len().max(1);
        }
    }
    let mut out: Vec<(String, bool)> = Vec::new();
    for (i, ch) in label.char_indices() {
        let h = hit[i];
        match out.last_mut() {
            Some((s, lh)) if *lh == h => s.push(ch),
            _ => out.push((ch.to_string(), h)),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_words_light_up_in_the_label() {
        let w = vec!["exa".to_string(), "freeze".to_string()];
        assert_eq!(split_matches("Freeze ExampleApp.exe", &w),
            vec![("Freeze".to_string(), true), (" ".to_string(), false), ("Exa".to_string(), true), ("mpleApp.exe".to_string(), false)]);
        assert_eq!(split_matches("claude.exe", &[]), vec![("claude.exe".to_string(), false)]);
    }
}
