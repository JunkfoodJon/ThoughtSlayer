//! Shared, virtualized data grid.
//!
//! Every tabular view in the app (connection table, log, devices) used to be an
//! `egui::Grid` of `Frame`+`Label` widgets laid out for *every* row on *every*
//! frame. That (a) scaled with total row count rather than what is visible —
//! the log alone can hold 10 000 entries — and (b) produced ragged per-cell
//! boxes whose widths followed their text rather than their column.
//!
//! `DataGrid` instead:
//! * computes fixed column x-ranges that fill the available width (a column has
//!   a minimum width and a share of the leftover), so every row lines up;
//! * paints a **sticky header** outside the scroll area (click = sort);
//! * lays out only the rows intersecting the viewport (`show_viewport`), so
//!   cost is O(visible rows) whatever the data size;
//! * gives each row one full-width interaction rect keyed by a caller-supplied
//!   **stable id** — a context menu opened on a row stays bound to that record
//!   even if the list re-sorts underneath it;
//! * elides overflowing cell text with `…` instead of clipping mid-glyph.

use eframe::egui;

use crate::ui::theme;

/// One column's layout contract.
#[derive(Clone, Copy)]
pub struct GridColumn {
    pub title:  &'static str,
    /// Width the column never shrinks below.
    pub min_w:  f32,
    /// Share of the width left over after every minimum is satisfied
    /// (0 = fixed width).
    pub weight: f32,
    /// Right-align (numeric columns).
    pub right:  bool,
    /// Header tooltip ("" = none).
    pub tip:    &'static str,
}

impl GridColumn {
    pub const fn new(title: &'static str, min_w: f32, weight: f32) -> Self {
        Self { title, min_w, weight, right: false, tip: "" }
    }
    pub const fn right(mut self) -> Self { self.right = true; self }
    pub const fn tip(mut self, tip: &'static str) -> Self { self.tip = tip; self }
}

/// Horizontal padding inside each cell.
pub const CELL_PAD: f32 = 6.0;

/// Per-row context handed to the row painter.
pub struct RowCtx {
    /// Index into the caller's (already sorted/filtered) data.
    pub idx:  usize,
    /// Full-width row rect in screen space.
    pub rect: egui::Rect,
    /// Click / secondary-click / context-menu response for the whole row.
    pub resp: egui::Response,
    xs:       std::sync::Arc<Vec<(f32, f32)>>,
}

impl RowCtx {
    /// Screen rect of column `col` within this row.
    pub fn cell(&self, col: usize) -> egui::Rect {
        let (x0, x1) = self.xs.get(col).copied().unwrap_or((0.0, 0.0));
        egui::Rect::from_x_y_ranges(self.rect.left() + x0..=self.rect.left() + x1, self.rect.y_range())
    }

    /// Rect spanning columns `from..=to`.
    pub fn span(&self, from: usize, to: usize) -> egui::Rect {
        self.cell(from).union(self.cell(to))
    }
}

/// What happened in the grid this frame.
#[derive(Default)]
pub struct GridOutput {
    /// Header column that was clicked (caller toggles its sort state).
    pub header_clicked: Option<usize>,
}

pub struct DataGrid<'a> {
    id:       egui::Id,
    cols:     &'a [GridColumn],
    sort:     Option<(usize, bool)>,
    header_h: f32,
    scroll_to: Option<usize>,
}

impl<'a> DataGrid<'a> {
    pub fn new(id_source: impl std::hash::Hash, cols: &'a [GridColumn]) -> Self {
        Self { id: egui::Id::new(id_source), cols, sort: None, header_h: 26.0, scroll_to: None }
    }

    /// Show a ▲/▼ marker on column `col`.
    pub fn sort(mut self, col: usize, ascending: bool) -> Self {
        self.sort = Some((col, ascending));
        self
    }

    /// Scroll just enough to bring row `row` into view this frame (keyboard
    /// navigation) — works for rows outside the viewport, which aren't laid out.
    pub fn scroll_to(mut self, row: Option<usize>) -> Self {
        self.scroll_to = row;
        self
    }

    /// Column x-ranges (relative to the grid's left edge) for a given width.
    fn layout(&self, avail_w: f32) -> (f32, Vec<(f32, f32)>) {
        let min_sum: f32 = self.cols.iter().map(|c| c.min_w).sum();
        let w_sum: f32 = self.cols.iter().map(|c| c.weight).sum::<f32>().max(0.0001);
        let total = avail_w.max(min_sum);
        let spare = total - min_sum;
        let mut x = 0.0;
        let xs = self.cols.iter().map(|c| {
            let w = c.min_w + spare * c.weight / w_sum;
            let r = (x, x + w);
            x += w;
            r
        }).collect();
        (total, xs)
    }

    /// Render the grid. `heights[i]` is row `i`'s height (use a uniform slice
    /// for plain tables); `row_id(i)` must be stable for the *record* at `i`
    /// across re-sorts; `row(ui, ctx)` paints one visible row.
    pub fn show(
        self,
        ui: &mut egui::Ui,
        heights: &[f32],
        row_id: impl Fn(usize) -> u64,
        mut row: impl FnMut(&mut egui::Ui, &RowCtx),
    ) -> GridOutput {
        let mut out = GridOutput::default();
        let avail_w = ui.available_width();
        // egui's floating vertical scroll bar is drawn over the content's right
        // edge; when the rows overflow, keep the columns clear of it (a
        // right-aligned last column — PID — was being cut off under it).
        let body_h = (ui.available_height() - self.header_h).max(0.0);
        let overflow = heights.iter().sum::<f32>() > body_h + 0.5;
        let gutter = if overflow { ui.spacing().scroll.bar_width + 2.0 } else { 0.0 };
        let (total_w, xs) = self.layout(avail_w - gutter);
        let xs = std::sync::Arc::new(xs);
        let hoff_id = self.id.with("hoff");
        let hoff: f32 = ui.data(|d| d.get_temp(hoff_id)).unwrap_or(0.0);

        // ── Sticky header ──────────────────────────────────────────
        let (hrect, _) = ui.allocate_exact_size(egui::vec2(avail_w, self.header_h), egui::Sense::hover());
        {
            let p = ui.painter_at(hrect);
            p.rect_filled(hrect, 0.0, theme::COLOR_BG);
            p.hline(hrect.x_range(), hrect.bottom() - 0.5,
                egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));
            for (i, col) in self.cols.iter().enumerate() {
                let (x0, x1) = xs[i];
                let cell = egui::Rect::from_x_y_ranges(
                    hrect.left() + x0 - hoff..=hrect.left() + x1 - hoff, hrect.y_range());
                let vis = cell.intersect(hrect);
                if vis.width() <= 1.0 { continue; }
                let resp = ui.interact(vis, self.id.with(("hdr", i)), egui::Sense::click());
                if resp.hovered() {
                    p.rect_filled(vis, 0.0, theme::COLOR_PANEL_2);
                }
                // Board C: every heading dim; the sorted one carries its arrow.
                let col_c = if resp.hovered() { theme::COLOR_TEXT } else { theme::COLOR_TEXT_DIM };
                let title = col.title.to_uppercase();
                let arrow = self.sort.filter(|(c, _)| *c == i).map(|(_, asc)| asc);
                // Letter-spaced, uppercase, medium weight; a small drawn
                // triangle after it on the sorted column.
                let aw = if arrow.is_some() { 12.0 } else { 0.0 };
                let g = theme::spaced(&p, &title, theme::strong(theme::FS_XS - 0.5), col_c, 0.7);
                let max_w = (cell.width() - CELL_PAD * 2.0 - aw).max(4.0);
                let g = if g.size().x > max_w { elided(&p, &title, col_c, theme::FS_XS - 0.5, max_w) } else { g };
                let x = if col.right { cell.right() - CELL_PAD - g.size().x - aw } else { cell.left() + CELL_PAD };
                let gw = g.size().x;
                p.galley(egui::pos2(x, cell.center().y - g.size().y / 2.0), g, col_c);
                if let Some(asc) = arrow {
                    let c = egui::pos2(x + gw + 8.0, cell.center().y);
                    let pts = if asc { vec![c + egui::vec2(-3.5, 2.0), c + egui::vec2(3.5, 2.0), c + egui::vec2(0.0, -2.5)] }
                              else { vec![c + egui::vec2(-3.5, -2.0), c + egui::vec2(3.5, -2.0), c + egui::vec2(0.0, 2.5)] };
                    p.add(egui::Shape::convex_polygon(pts, col_c, egui::Stroke::NONE));
                }
                if resp.clicked() { out.header_clicked = Some(i); }
                if !col.tip.is_empty() { resp.on_hover_text(col.tip); }
            }
        }

        // ── Body (virtualized) ─────────────────────────────────────
        let n = heights.len();
        // Prefix sums → row tops (content space).
        let mut tops = Vec::with_capacity(n + 1);
        let mut acc = 0.0_f32;
        for &h in heights { tops.push(acc); acc += h; }
        tops.push(acc);
        let total_h = acc;

        let scroll = if total_w > avail_w + 0.5 {
            egui::ScrollArea::both()
        } else {
            egui::ScrollArea::vertical()
        };
        let so = scroll
            .id_source(self.id.with("body"))
            .auto_shrink([false, false])
            .show_viewport(ui, |ui, viewport| {
                let origin = ui.max_rect().min;
                ui.allocate_rect(
                    egui::Rect::from_min_size(origin, egui::vec2(total_w, total_h.max(1.0))),
                    egui::Sense::hover());
                if n == 0 { return; }
                if let Some(t) = self.scroll_to.filter(|&t| t < n) {
                    if tops[t] < viewport.min.y || tops[t + 1] > viewport.max.y {
                        // x-range = what's visible now, so only y scrolls.
                        let target = egui::Rect::from_x_y_ranges(
                            origin.x + viewport.min.x..=origin.x + viewport.max.x,
                            origin.y + tops[t]..=origin.y + tops[t + 1]);
                        ui.scroll_to_rect(target, None);
                    }
                }
                // First row whose bottom is below the viewport top.
                let first = tops.partition_point(|&t| t <= viewport.min.y).saturating_sub(1);
                let mut i = first;
                while i < n && tops[i] < viewport.max.y {
                    let rect = egui::Rect::from_min_size(
                        egui::pos2(origin.x, origin.y + tops[i]),
                        egui::vec2(total_w, heights[i]));
                    let resp = ui.interact(rect, self.id.with(("row", row_id(i))), egui::Sense::click());
                    let ctx = RowCtx { idx: i, rect, resp, xs: xs.clone() };
                    row(ui, &ctx);
                    i += 1;
                }
            });
        let new_off = so.state.offset.x;
        if (new_off - hoff).abs() > 0.1 {
            ui.data_mut(|d| d.insert_temp(hoff_id, new_off));
            ui.ctx().request_repaint(); // header catches up next frame
        }
        out
    }
}

/// Paint `text` inside `cell` (vertically centered, padded), eliding with `…`
/// if it does not fit. `strong` uses the brighter weight via a 0.3px offset
/// double-draw-free approach: egui has no bold monospace, so it simply maps to
/// the same font — kept as a parameter for call-site intent.
pub fn cell_text(painter: &egui::Painter, cell: egui::Rect, text: &str,
                 color: egui::Color32, size: f32, right: bool, _strong: bool) {
    let max_w = (cell.width() - CELL_PAD * 2.0).max(4.0);
    let galley = elided(painter, text, color, size, max_w);
    let y = cell.center().y - galley.size().y / 2.0;
    let x = if right { cell.right() - CELL_PAD - galley.size().x } else { cell.left() + CELL_PAD };
    painter.galley(egui::pos2(x, y), galley, color);
}

/// Single-line galley elided to `max_w` with a trailing `…`.
pub fn elided(painter: &egui::Painter, text: &str, color: egui::Color32, size: f32, max_w: f32)
    -> std::sync::Arc<egui::Galley>
{
    let mut job = egui::text::LayoutJob::single_section(
        text.to_string(),
        egui::TextFormat { font_id: egui::FontId::monospace(size), color, ..Default::default() },
    );
    job.wrap = egui::text::TextWrapping {
        max_width: max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('\u{2026}'),
    };
    painter.layout_job(job)
}

/// A small rounded "pill" label (status badges) inside `cell`, left-aligned.
/// Returns the pill's right edge so callers can place a follow-on marker.
pub fn cell_pill(painter: &egui::Painter, cell: egui::Rect, x: f32, text: &str,
                 fg: egui::Color32, bg: egui::Color32) -> f32 {
    let g = theme::spaced(painter, &text.to_uppercase(), theme::strong(theme::FS_XS - 1.0), fg, 0.8);
    let h = 20.0_f32.min(cell.height() - 4.0);
    let r = egui::Rect::from_min_size(
        egui::pos2(x, cell.center().y - h / 2.0),
        egui::vec2(g.size().x + 14.0, h));
    painter.rect_filled(r, 3.0, bg);
    painter.rect_stroke(r, 3.0, egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.28)));
    painter.galley(egui::pos2(r.left() + 7.0, r.center().y - g.size().y / 2.0), g, fg);
    r.right()
}

/// Paint a row's background: base tint, a soft gold hover, selection (gold
/// wash + a 2 px gold bar at the left edge), and a hairline bottom rule. The
/// verdict itself is carried by the row's pill (shape + word), so `accent`
/// only edges FOE rows.
pub fn row_background(painter: &egui::Painter, ctx: &RowCtx, base: egui::Color32,
                      accent: egui::Color32, selected: bool) {
    let r = ctx.rect;
    let fill = if selected {
        theme::COLOR_SELECTION
    } else if ctx.resp.hovered() {
        lift(base, 9)
    } else {
        base
    };
    painter.rect_filled(r, 0.0, fill);
    if selected {
        painter.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(2.0, r.height())), 0.0, theme::COLOR_GOLD_BRIGHT);
    } else if accent.r() > 200 && accent.g() < 100 {
        painter.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(2.0, r.height())), 0.0, accent);
    }
    painter.hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_RULE));
}

/// Brighten an opaque color by `d` per channel (saturating).
pub fn lift(c: egui::Color32, d: u8) -> egui::Color32 {
    egui::Color32::from_rgb(c.r().saturating_add(d), c.g().saturating_add(d), c.b().saturating_add(d / 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_fills_width_and_respects_minimums() {
        let cols = [GridColumn::new("a", 50.0, 1.0), GridColumn::new("b", 100.0, 0.0),
                    GridColumn::new("c", 50.0, 3.0)];
        let g = DataGrid::new("t", &cols);
        let (total, xs) = g.layout(600.0);
        assert_eq!(total, 600.0);
        assert!((xs[2].1 - 600.0).abs() < 0.01, "last column ends at the right edge");
        assert!((xs[1].1 - xs[1].0 - 100.0).abs() < 0.01, "weight-0 column stays fixed");
        // 400 spare split 1:3.
        assert!((xs[0].1 - xs[0].0 - 150.0).abs() < 0.01);
        // Narrower than the minimums → total grows (horizontal scroll), no column shrinks.
        let (total, xs) = g.layout(120.0);
        assert_eq!(total, 200.0);
        assert!((xs[0].1 - xs[0].0 - 50.0).abs() < 0.01);
    }
}
