//! 24-hour ghost trails on the map (INTELLIGENCE_BATCH3 U6).
//!
//! A faint layer of where programs went in the last 24 hours, from the
//! connection log; places first reached today are brighter. It is drawn into a
//! texture of the visible map window and rebuilt only when its data changes
//! (at most once a minute) or the view has settled somewhere new. Every other
//! frame paints one textured quad, anchored in lon/lat so it moves with the map
//! between rebuilds. Nothing runs while the layer is off or the map is hidden.

use eframe::egui;

use crate::ui::theme;

/// One place a program reached (one per program per ~0.25° cell).
#[derive(Debug, Clone, PartialEq)]
pub struct Ghost {
    pub lat: f32,
    pub lon: f32,
    /// Lower-case program name.
    pub process: String,
    /// Reached for the first time today (NEW TODAY): drawn brighter.
    pub fresh: bool,
}

/// How far back the trails reach.
pub const WINDOW_SECS: f64 = 86_400.0;
/// The ghost list is rebuilt at most this often.
pub const DATA_EVERY_SECS: f64 = 60.0;
/// Most places kept (the newest win).
pub const MAX_GHOSTS: usize = 2_000;
/// The view must hold still this long before the texture is redrawn.
const SETTLE_SECS: f64 = 0.2;
/// Per-trail opacity (0–255): old trails whisper, today's firsts speak up.
const ALPHA_OLD: f32 = 34.0;
const ALPHA_FRESH: f32 = 96.0;

/// Deduplicate log rows `(timestamp, process, lat, lon, fresh)` — newest first —
/// into ghosts: rows older than the window or without a location are dropped,
/// one ghost per program per ~0.25° cell, `fresh` if any row there was.
pub fn collect<'a>(rows: impl Iterator<Item = (f64, &'a str, f32, f32, bool)>, now: f64) -> Vec<Ghost> {
    let mut out: Vec<Ghost> = Vec::new();
    let mut index: std::collections::HashMap<(String, i32, i32), usize> = std::collections::HashMap::new();
    for (ts, process, lat, lon, fresh) in rows {
        if now - ts > WINDOW_SECS || ts > now + 60.0 { continue; }
        if (lat == 0.0 && lon == 0.0) || !lat.is_finite() || !lon.is_finite() { continue; }
        let process = process.to_ascii_lowercase();
        let key = (process.clone(), (lat * 4.0).round() as i32, (lon * 4.0).round() as i32);
        match index.get(&key) {
            Some(&i) => out[i].fresh |= fresh,
            None => {
                if out.len() >= MAX_GHOSTS { continue; }
                index.insert(key, out.len());
                out.push(Ghost { lat, lon, process, fresh });
            }
        }
    }
    out
}

/// How far every map arc bows, as a share of its length. Proportional — no
/// pixel clamp — so an arc keeps its shape at every zoom level: the map's
/// projection is linear, so the whole curve simply scales with the map.
pub const ARC_BEND: f32 = 0.22;

/// Control point of the quadratic arc from `a` to `b` (screen space), bowed
/// to the left of the direction of travel. Every arc on the map uses it —
/// live arcs, inbound arcs and these trails — so they line up.
pub fn arc_control(a: [f32; 2], b: [f32; 2]) -> [f32; 2] {
    let d = [b[0] - a[0], b[1] - a[1]];
    [a[0] + d[0] * 0.5 - d[1] * ARC_BEND, a[1] + d[1] * 0.5 + d[0] * ARC_BEND]
}

/// The arc a trail follows, in pixels: the same bend as the live arcs, so a
/// trail lies under its live arc when both are shown.
fn arc(home: [f32; 2], to: [f32; 2], ppp: f32) -> Option<[[f32; 2]; 3]> {
    let d = [to[0] - home[0], to[1] - home[1]];
    if (d[0] * d[0] + d[1] * d[1]).sqrt() < 6.0 * ppp { return None; }
    Some([home, arc_control(home, to), to])
}

/// Anti-aliased (Wu) line coverage → `hits` as (pixel index, coverage).
fn wu(a: [f32; 2], b: [f32; 2], w: usize, h: usize, hits: &mut Vec<(u32, f32)>) {
    let (mut x0, mut y0, mut x1, mut y1) = (a[0], a[1], b[0], b[1]);
    let steep = (y1 - y0).abs() > (x1 - x0).abs();
    if steep { std::mem::swap(&mut x0, &mut y0); std::mem::swap(&mut x1, &mut y1); }
    if x0 > x1 { std::mem::swap(&mut x0, &mut x1); std::mem::swap(&mut y0, &mut y1); }
    // A segment wholly beside the canvas sweeps nothing.
    let other = if steep { w } else { h } as f32;
    if y0.max(y1) < -1.0 || y0.min(y1) > other + 1.0 { return; }
    let dx = x1 - x0;
    let g = if dx.abs() < 1e-6 { 0.0 } else { (y1 - y0) / dx };
    let mut plot = |x: i64, y: i64, c: f32| {
        let (px, py) = if steep { (y, x) } else { (x, y) };
        if px >= 0 && py >= 0 && (px as usize) < w && (py as usize) < h && c > 0.0 {
            hits.push(((py as usize * w + px as usize) as u32, c));
        }
    };
    // Clip the sweep to the canvas so an off-screen segment costs nothing.
    let lim = if steep { h } else { w } as f32;
    let xs = x0.round().max(-1.0);
    let xe = x1.round().min(lim);
    let mut x = xs;
    while x <= xe {
        let y = y0 + g * (x - x0);
        let yi = y.floor();
        let f = y - yi;
        plot(x as i64, yi as i64, 1.0 - f);
        plot(x as i64, yi as i64 + 1, f);
        x += 1.0;
    }
}

/// Draw each trail `(home → destination, fresh)` into a `w × h` premultiplied
/// RGBA buffer. Within one trail a pixel counts once (no beads at the joints);
/// across trails light adds up, so busy corridors read brighter.
pub fn rasterize(w: usize, h: usize, home: [f32; 2], dests: &[([f32; 2], bool)], ppp: f32) -> Vec<u8> {
    let mut px = vec![0u8; w * h * 4];
    let mut hits: Vec<(u32, f32)> = Vec::new();
    let (wf, hf) = (w as f32, h as f32);
    for &(to, fresh) in dests {
        let Some([p0, cp, p2]) = arc(home, to, ppp) else { continue };
        let min_x = p0[0].min(cp[0]).min(p2[0]);
        let max_x = p0[0].max(cp[0]).max(p2[0]);
        let min_y = p0[1].min(cp[1]).min(p2[1]);
        let max_y = p0[1].max(cp[1]).max(p2[1]);
        if max_x < -2.0 || min_x > wf + 2.0 || max_y < -2.0 || min_y > hf + 2.0 { continue; }
        hits.clear();
        let dist = ((p2[0] - p0[0]).powi(2) + (p2[1] - p0[1]).powi(2)).sqrt();
        let n = ((dist / (12.0 * ppp)) as usize).clamp(8, 48);
        let bez = |t: f32| {
            let m = 1.0 - t;
            [m * m * p0[0] + 2.0 * m * t * cp[0] + t * t * p2[0], m * m * p0[1] + 2.0 * m * t * cp[1] + t * t * p2[1]]
        };
        let mut prev = p0;
        for i in 1..=n {
            let q = bez(i as f32 / n as f32);
            wu(prev, q, w, h, &mut hits);
            prev = q;
        }
        // A small dot where the trail ends.
        let r = 1.6 * ppp;
        let (cx, cy) = (p2[0], p2[1]);
        for yy in (cy - r - 1.0).floor() as i64..=(cy + r + 1.0).ceil() as i64 {
            for xx in (cx - r - 1.0).floor() as i64..=(cx + r + 1.0).ceil() as i64 {
                if xx < 0 || yy < 0 || xx as usize >= w || yy as usize >= h { continue; }
                let d = ((xx as f32 + 0.5 - cx).powi(2) + (yy as f32 + 0.5 - cy).powi(2)).sqrt();
                let c = (r + 0.5 - d).clamp(0.0, 1.0);
                if c > 0.0 { hits.push(((yy as usize * w + xx as usize) as u32, c)); }
            }
        }
        // One contribution per pixel per trail: keep the strongest coverage.
        hits.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.total_cmp(&a.1)));
        hits.dedup_by_key(|h| h.0);
        let (col, alpha) = if fresh { (theme::P_PHOSPHOR, ALPHA_FRESH) } else { (theme::COLOR_ROUTINE, ALPHA_OLD) };
        for &(i, c) in &hits {
            let a = alpha * c.min(1.0) / 255.0;
            let o = i as usize * 4;
            px[o]     = px[o].saturating_add((col.r() as f32 * a) as u8);
            px[o + 1] = px[o + 1].saturating_add((col.g() as f32 * a) as u8);
            px[o + 2] = px[o + 2].saturating_add((col.b() as f32 * a) as u8);
            px[o + 3] = px[o + 3].saturating_add((255.0 * a) as u8);
        }
    }
    px
}

/// What the texture was drawn for: the view and the data behind it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ViewKey {
    /// Visible window in degrees: lon_min, lat_max, lon_max, lat_min.
    pub geo: [f32; 4],
    /// Screen size in points, and pixels per point.
    pub size: [f32; 2],
    pub ppp: f32,
    pub home: [f32; 2],
}

#[derive(Default)]
pub struct GhostLayer {
    ghosts: Vec<Ghost>,
    data_at: f64,
    /// (log length, newest entry id) the list was built from.
    data_mark: (usize, u64),
    data_gen: u64,
    tex: Option<egui::TextureHandle>,
    tex_for: Option<(ViewKey, u64, Option<String>)>,
    seen: Option<ViewKey>,
    seen_at: f64,
}

impl GhostLayer {
    /// Due for a rebuild: never built, or a minute passed and the log moved.
    pub fn needs_data(&self, now: f64, mark: (usize, u64)) -> bool {
        self.data_at == 0.0 || (now - self.data_at >= DATA_EVERY_SECS && mark != self.data_mark)
    }

    pub fn set_data(&mut self, ghosts: Vec<Ghost>, now: f64, mark: (usize, u64)) {
        if ghosts != self.ghosts { self.data_gen = self.data_gen.wrapping_add(1); }
        self.ghosts = ghosts;
        self.data_at = now;
        self.data_mark = mark;
    }

    /// Places in the list (optionally one program's), and how many are new today.
    pub fn counts(&self, focus: Option<&str>) -> (usize, usize) {
        let mut n = (0, 0);
        for g in self.ghosts.iter().filter(|g| focus.map_or(true, |f| g.process.eq_ignore_ascii_case(f))) {
            n.0 += 1;
            if g.fresh { n.1 += 1; }
        }
        n
    }

    /// Layer off: free the texture (the list is small and kept).
    pub fn release(&mut self) {
        self.tex = None;
        self.tex_for = None;
        self.seen = None;
    }

    /// Paint the trails into `view`. `ll` projects (lat, lon) to the screen.
    pub fn paint(&mut self, ctx: &egui::Context, painter: &egui::Painter, view: egui::Rect, key: ViewKey,
                 ll: impl Fn(f32, f32) -> egui::Pos2, focus: Option<&str>, now: f64) {
        if self.seen != Some(key) {
            self.seen = Some(key);
            self.seen_at = now;
        }
        let want = (key, self.data_gen, focus.map(str::to_ascii_lowercase));
        let stale = self.tex_for.as_ref() != Some(&want);
        if stale && (self.tex.is_none() || now - self.seen_at >= SETTLE_SECS) {
            let w = ((view.width() * key.ppp) as usize).clamp(1, 4096);
            let h = ((view.height() * key.ppp) as usize).clamp(1, 4096);
            let to_px = |p: egui::Pos2| [(p.x - view.left()) * key.ppp, (p.y - view.top()) * key.ppp];
            let home = to_px(ll(key.home[1], key.home[0]));
            let dests: Vec<([f32; 2], bool)> = self.ghosts.iter()
                .filter(|g| want.2.as_deref().map_or(true, |f| g.process == f))
                .map(|g| (to_px(ll(g.lat, g.lon)), g.fresh))
                .collect();
            let img = egui::ColorImage::from_rgba_premultiplied([w, h], &rasterize(w, h, home, &dests, key.ppp));
            match &mut self.tex {
                Some(t) if t.size() == [w, h] => t.set(img, egui::TextureOptions::LINEAR),
                _ => self.tex = Some(ctx.load_texture("ghost_trails", img, egui::TextureOptions::LINEAR)),
            }
            self.tex_for = Some(want);
        } else if stale {
            // Waiting for the view to settle: one frame when it has.
            ctx.request_repaint_after(std::time::Duration::from_secs_f64(SETTLE_SECS));
        }
        let (Some(tex), Some((built, ..))) = (&self.tex, &self.tex_for) else { return };
        // Where the drawn window sits now (the map may have moved since).
        let [lon_min, lat_max, lon_max, lat_min] = built.geo;
        let rect = egui::Rect::from_min_max(ll(lat_max, lon_min), ll(lat_min, lon_max));
        painter.image(tex.id(), rect, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            egui::Color32::WHITE);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn collect_keeps_one_place_per_program_within_a_day() {
        let now = 1_790_000_000.0;
        let rows = vec![
            (now - 10.0, "Chrome.exe", 52.37, 4.89, false),
            (now - 20.0, "chrome.exe", 52.36, 4.90, true),   // same ~0.25° cell → fresh ORs in
            (now - 30.0, "svchost.exe", 52.37, 4.89, false), // another program, same place
            (now - 40.0, "chrome.exe", 0.0, 0.0, false),     // no location
            (now - WINDOW_SECS - 1.0, "old.exe", 10.0, 10.0, false),
            (now - 50.0, "chrome.exe", 40.71, -74.0, false),
        ];
        let g = collect(rows.into_iter(), now);
        assert_eq!(g.len(), 3, "{g:?}");
        assert_eq!(g[0], Ghost { lat: 52.37, lon: 4.89, process: "chrome.exe".into(), fresh: true });
        assert_eq!(g[1].process, "svchost.exe");
        assert!(!g.iter().any(|x| x.process == "old.exe"));
        let many = (0..3000).map(|i| (now, "x.exe", (i / 60) as f32 + 1.0, (i % 60) as f32 + 1.0, false));
        assert_eq!(collect(many, now).len(), MAX_GHOSTS, "bounded");
    }

    #[test]
    fn a_trail_lights_its_path_once_and_trails_add_up() {
        let (w, h) = (200, 100);
        let px = rasterize(w, h, [10.0, 20.0], &[([190.0, 20.0], false)], 1.0);
        let alpha = |px: &[u8], x: usize, y: usize| px[(y * w + x) * 4 + 3];
        // The far corner stays dark; the arc bows like a live arc and ends in a dot.
        assert_eq!(alpha(&px, 199, 99), 0);
        assert!(alpha(&px, 190, 20) > 0, "end dot");
        assert!((0..w).any(|x| alpha(&px, x, 39) > 0 || alpha(&px, x, 40) > 0), "bows ~40 px down at the middle");
        let lit: Vec<usize> = (0..w * h).filter(|&i| px[i * 4 + 3] > 0).collect();
        assert!(lit.len() > 150, "a continuous trail: {}", lit.len());
        // No pixel brighter than one trail's alpha: joints don't bead.
        assert!(lit.iter().all(|&i| px[i * 4 + 3] as f32 <= ALPHA_OLD + 0.5));
        // The same trail twice is brighter (density), and today's is brighter still.
        let two = rasterize(w, h, [10.0, 20.0], &[([190.0, 20.0], false), ([190.0, 20.0], false)], 1.0);
        assert!(alpha(&two, 190, 20) > alpha(&px, 190, 20));
        let fresh = rasterize(w, h, [10.0, 20.0], &[([190.0, 20.0], true)], 1.0);
        assert!(alpha(&fresh, 190, 20) > alpha(&px, 190, 20));
        // Premultiplied: colour never exceeds alpha.
        assert!((0..w * h).all(|i| two[i * 4] <= two[i * 4 + 3].saturating_add(1)));
    }

    #[test]
    fn arcs_keep_their_shape_at_every_zoom() {
        // Zooming scales every screen point about the zoom centre; the
        // control point must scale with it (no pixel clamp bending it).
        let (a, b) = ([100.0_f32, 200.0], [400.0_f32, 120.0]);
        let c = arc_control(a, b);
        for s in [0.05_f32, 0.5, 3.0, 24.0] {
            let z = |p: [f32; 2]| [640.0 + (p[0] - 640.0) * s, 360.0 + (p[1] - 360.0) * s];
            let cz = arc_control(z(a), z(b));
            let want = z(c);
            assert!((cz[0] - want[0]).abs() < 1e-2 * s.max(1.0) && (cz[1] - want[1]).abs() < 1e-2 * s.max(1.0),
                "zoom {s}: {cz:?} vs {want:?}");
        }
        // The bow is a fixed share of the length, to the left of travel.
        let c = arc_control([0.0, 0.0], [100.0, 0.0]);
        assert_eq!(c, [50.0, 100.0 * ARC_BEND]);
    }

    #[test]
    fn off_canvas_and_tiny_trails_cost_nothing() {
        let px = rasterize(50, 50, [25.0, 25.0], &[([5000.0, 5000.0], false), ([27.0, 26.0], false)], 1.0);
        // The far trail may cross the canvas near home, but the tiny one is skipped entirely.
        let px_far_only = rasterize(50, 50, [25.0, 25.0], &[([5000.0, 5000.0], false)], 1.0);
        assert_eq!(px, px_far_only);
        let none = rasterize(50, 50, [-900.0, -900.0], &[([-800.0, -950.0], true)], 1.0);
        assert!(none.iter().all(|&b| b == 0));
    }

    #[test]
    fn data_rebuilds_at_most_once_a_minute_and_only_on_change() {
        let mut l = GhostLayer::default();
        assert!(l.needs_data(100.0, (0, 0)), "first time");
        l.set_data(vec![], 100.0, (5, 9));
        assert!(!l.needs_data(130.0, (6, 10)), "within the minute");
        assert!(!l.needs_data(200.0, (5, 9)), "nothing new in the log");
        assert!(l.needs_data(200.0, (6, 10)));
        let g = Ghost { lat: 1.0, lon: 1.0, process: "a.exe".into(), fresh: true };
        let gen = l.data_gen;
        l.set_data(vec![g.clone()], 200.0, (6, 10));
        assert_ne!(l.data_gen, gen, "new data → redraw");
        let gen = l.data_gen;
        l.set_data(vec![g], 300.0, (7, 11));
        assert_eq!(l.data_gen, gen, "same places → no redraw");
        assert_eq!(l.counts(None), (1, 1));
        assert_eq!(l.counts(Some("A.EXE")), (1, 1));
        assert_eq!(l.counts(Some("b.exe")), (0, 0));
    }
}
