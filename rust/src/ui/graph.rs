//! Force-directed layout engine for the Connection Graph tab.
//!
//! This is a pure layout/physics engine — it owns persistent node positions
//! (so the graph is stable frame-to-frame and animates smoothly as it relaxes)
//! but does no drawing.  Rendering, hit-testing, tooltips and context menus
//! live in `app.rs::show_graph_tab`, which needs access to app state
//! (dns cache, pending table actions, inspect target) the same way the map tab
//! does.
//!
//! Coordinate spaces
//! -----------------
//! - **World**: layout space, `Vec2` offsets from the HOME node which is pinned
//!   at the origin `(0,0)`.  The simulation runs entirely here.
//! - **Screen**: `world * zoom + rect.center() + pan`.  Computed by the caller.
//!
//! Physics: a standard spring-electrical model.
//!   - every node repels every other node (inverse-square),
//!   - edges act as springs pulling their endpoints toward a rest length,
//!   - a weak gravity toward the origin keeps disconnected pieces on-screen,
//!   - velocities are damped each step so the graph settles instead of ringing.

use std::collections::{HashMap, HashSet};

use eframe::egui::Vec2;
use rand::Rng;

/// The HOME node is always pinned here.
pub const HOME_ID: &str = "home";

// ── Tuning constants ───────────────────────────────────────────────

const REPULSION:     f32 = 9000.0; // pairwise electrostatic strength
const SPRING_K:      f32 = 0.045;  // edge spring stiffness
const REST_LENGTH:   f32 = 96.0;   // preferred edge length (world units)
const GRAVITY:       f32 = 0.012;  // pull toward origin
const DAMPING:       f32 = 0.82;   // per-step velocity retention
const MAX_SPEED:     f32 = 40.0;   // clamp per-step displacement (anti-explosion)
const MIN_DIST:      f32 = 12.0;   // floor on pairwise distance (anti-singularity)
const SUBSTEPS:      usize = 2;    // physics iterations per rendered frame

/// Upper bound on simulated nodes. O(n²) repulsion stays cheap well past this;
/// the cap is a safety net so a pathological connection storm can't stall the
/// UI thread. The caller is responsible for trimming to the most relevant nodes
/// and surfacing that a trim happened.
pub const MAX_NODES: usize = 300;

struct NodeState {
    pos: Vec2,
    vel: Vec2,
}

pub struct GraphLayout {
    nodes: HashMap<String, NodeState>,
    pub pan:  Vec2,
    pub zoom: f32,
    /// Kinetic energy (Σ|v|²) after the last integration step. Once the layout
    /// is at rest and nothing changed, `step` skips the O(n²) pass entirely
    /// (it used to run every frame forever at the tab's 30 fps).
    energy: f32,
    /// Hash of the edge set, so a new/removed edge wakes the simulation.
    edge_sig: u64,
}

/// Below this Σ|v|² the layout counts as settled.
const REST_ENERGY: f32 = 0.02;

impl GraphLayout {
    pub fn new() -> Self {
        Self {
            nodes: HashMap::new(),
            pan:   Vec2::ZERO,
            zoom:  1.0,
            energy: f32::INFINITY,
            edge_sig: 0,
        }
    }

    /// World-space position of a node (origin if unknown).
    pub fn world_of(&self, id: &str) -> Vec2 {
        self.nodes.get(id).map(|n| n.pos).unwrap_or(Vec2::ZERO)
    }

    /// Directly place a node (used while the user drags it). Zeroes its velocity
    /// so it doesn't fling away when released.
    pub fn set_world(&mut self, id: &str, pos: Vec2) {
        if let Some(n) = self.nodes.get_mut(id) {
            n.pos = pos;
            n.vel = Vec2::ZERO;
        }
        self.energy = f32::INFINITY; // neighbours must re-relax around it
    }

    /// True once the layout has come to rest (no integration running).
    pub fn is_settled(&self) -> bool { self.energy < REST_ENERGY }

    /// Advance the simulation one frame.
    ///
    /// - `node_ids`:  every node that currently exists (HOME included).
    /// - `edges`:     parent→child id pairs; endpoints missing from `node_ids`
    ///                are ignored.
    /// - `pinned`:    a node the user is dragging — held fixed this frame.
    ///
    /// New ids are seeded near the origin; ids no longer present are dropped so
    /// their positions don't leak memory across a long session.
    pub fn step(&mut self, node_ids: &[String], edges: &[(String, String)], pinned: Option<&str>) {
        let sig = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            edges.len().hash(&mut h);
            for (a, b) in edges { a.hash(&mut h); b.hash(&mut h); }
            node_ids.len().hash(&mut h);
            for id in node_ids { id.hash(&mut h); }
            h.finish()
        };
        self.step_gen(node_ids, edges, pinned, sig);
    }

    /// Like `step`, but the caller supplies `topology_gen`, a value that
    /// changes whenever `node_ids`/`edges` change (the app's cached-model
    /// generation). While it is unchanged, the node-set sync and edge
    /// re-hashing are skipped entirely, and a settled layout does no work.
    pub fn step_gen(&mut self, node_ids: &[String], edges: &[(String, String)],
                    pinned: Option<&str>, topology_gen: u64) {
        let topology_changed = topology_gen != self.edge_sig || self.nodes.is_empty();
        let changed = topology_changed && self.sync_nodes(node_ids);
        if changed || topology_changed || pinned.is_some() {
            self.energy = f32::INFINITY;
            self.edge_sig = topology_gen;
        }
        if self.energy < REST_ENERGY {
            return; // at rest — nothing to simulate
        }
        for _ in 0..SUBSTEPS {
            self.integrate(edges, pinned);
        }
        // HOME is the fixed anchor of the whole layout.
        if let Some(home) = self.nodes.get_mut(HOME_ID) {
            home.pos = Vec2::ZERO;
            home.vel = Vec2::ZERO;
        }
        self.clamp_outliers(pinned);
        // Measured after the clamp: a node held on the boundary is pushed out
        // and reeled back every frame, and its push used to count as motion,
        // so a layout with one busy hub never came to rest (the tab repainted
        // 30 times a second for as long as it was open).
        self.energy = self.nodes.values().map(|n| n.vel.length_sq()).sum();
    }

    /// Median-distance outlier clamp: pull any node sitting further than
    /// `1.8 × median` from the origin back onto that boundary. Keeps a chatty
    /// hub (HOME or a busy process) from flinging its endpoints off-canvas while
    /// leaving the bulk of the layout untouched. HOME and the pinned node are
    /// exempt. A few passes let the median re-settle as outliers are reeled in.
    fn clamp_outliers(&mut self, pinned: Option<&str>) {
        for _ in 0..3 {
            let mut dists: Vec<f32> = self.nodes.iter()
                .filter(|(id, _)| id.as_str() != HOME_ID)
                .map(|(_, n)| n.pos.length())
                .collect();
            if dists.len() < 3 { return; }
            dists.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            let median = dists[dists.len() / 2];
            if median <= f32::EPSILON { return; }
            let limit = median * 1.8;
            for (id, node) in self.nodes.iter_mut() {
                if id == HOME_ID || Some(id.as_str()) == pinned { continue; }
                let d = node.pos.length();
                if d > limit && d > 0.0 {
                    node.pos = node.pos / d * limit;
                    node.vel = Vec2::ZERO;
                }
            }
        }
    }

    /// Axis-aligned world-space bounding box over all nodes (`None` if empty).
    /// Used by the caller to auto-fit the view.
    pub fn bounds(&self) -> Option<(Vec2, Vec2)> {
        let mut nodes = self.nodes.values();
        let first = nodes.next()?.pos;
        let (mut min, mut max) = (first, first);
        for n in self.nodes.values() {
            min.x = min.x.min(n.pos.x);
            min.y = min.y.min(n.pos.y);
            max.x = max.x.max(n.pos.x);
            max.y = max.y.max(n.pos.y);
        }
        Some((min, max))
    }

    /// Add states for new ids, remove states for departed ids. Returns whether
    /// the node set changed.
    fn sync_nodes(&mut self, node_ids: &[String]) -> bool {
        let present: HashSet<&str> = node_ids.iter().map(|s| s.as_str()).collect();
        let before = self.nodes.len();
        self.nodes.retain(|id, _| id == HOME_ID || present.contains(id.as_str()));
        let mut changed = self.nodes.len() != before;

        let mut rng = rand::thread_rng();
        for id in node_ids {
            if self.nodes.contains_key(id) {
                continue;
            }
            let pos = if id == HOME_ID {
                Vec2::ZERO
            } else {
                // Seed on a ring around the origin at a random angle so the
                // relaxation has something to push apart. Radius varies a little
                // to avoid perfectly-overlapping seeds (which would explode).
                let ang = rng.gen_range(0.0_f32..std::f32::consts::TAU);
                let rad = rng.gen_range(60.0_f32..180.0);
                Vec2::new(ang.cos() * rad, ang.sin() * rad)
            };
            self.nodes.insert(id.clone(), NodeState { pos, vel: Vec2::ZERO });
            changed = true;
        }
        changed
    }

    fn integrate(&mut self, edges: &[(String, String)], pinned: Option<&str>) {
        // Index-based pass: positions/forces in flat Vecs, edges resolved to
        // index pairs once. The old version did four string-keyed HashMap
        // lookups (SipHash of the id) per pair inside the O(n²) loop and
        // allocated an id Vec + force HashMap every substep.
        let ids: Vec<&String> = self.nodes.keys().collect();
        let n = ids.len();
        let index: HashMap<&str, usize> = ids.iter().enumerate().map(|(i, s)| (s.as_str(), i)).collect();
        let pos: Vec<Vec2> = ids.iter().map(|id| self.nodes[*id].pos).collect();
        let mut force = vec![Vec2::ZERO; n];

        // 1. Pairwise repulsion.
        for i in 0..n {
            let pi = pos[i];
            for j in (i + 1)..n {
                let mut d = pi - pos[j];
                let mut len = d.length();
                if len < MIN_DIST {
                    // Nudge coincident nodes apart deterministically-ish.
                    d = Vec2::new(MIN_DIST, 0.0);
                    len = MIN_DIST;
                }
                let f = d / len * (REPULSION / (len * len));
                force[i] += f;
                force[j] -= f;
            }
        }

        // 2. Edge springs.
        for (a, b) in edges {
            let (Some(&ia), Some(&ib)) = (index.get(a.as_str()), index.get(b.as_str())) else { continue };
            let d = pos[ib] - pos[ia];
            let len = d.length().max(MIN_DIST);
            let f = d / len * (SPRING_K * (len - REST_LENGTH));
            force[ia] += f;
            force[ib] -= f;
        }

        // 3. Gravity toward origin, 4. integrate with damping + speed clamp.
        // `values_mut()` walks the map in the same order `keys()` did (no
        // mutation in between), so index i still names the same node.
        let pinned_i = pinned.and_then(|p| index.get(p).copied());
        let home_i = index.get(HOME_ID).copied();
        drop(index);
        drop(ids);
        let mut energy = 0.0_f32;
        for (i, node) in self.nodes.values_mut().enumerate() {
            if Some(i) == pinned_i || Some(i) == home_i { continue; }
            let f = force[i] - pos[i] * GRAVITY;
            node.vel = (node.vel + f) * DAMPING;
            let speed = node.vel.length();
            if speed > MAX_SPEED {
                node.vel = node.vel / speed * MAX_SPEED;
            }
            node.pos += node.vel;
            energy += node.vel.length_sq();
        }
        self.energy = energy;
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn step_gen_skips_work_until_topology_changes() {
        let mut g = GraphLayout::new();
        let mut node_ids = ids(&[HOME_ID, "proc:a", "ip:1.1.1.1", "ip:2.2.2.2"]);
        let mut edges = vec![
            (HOME_ID.to_string(), "proc:a".to_string()),
            ("proc:a".to_string(), "ip:1.1.1.1".to_string()),
            ("proc:a".to_string(), "ip:2.2.2.2".to_string()),
        ];
        for _ in 0..2000 {
            g.step_gen(&node_ids, &edges, None, 7);
            if g.is_settled() { break; }
        }
        assert!(g.is_settled(), "layout should come to rest");
        let before = g.world_of("ip:1.1.1.1");
        // Same generation: no sync, no integration — nothing moves.
        for _ in 0..50 { g.step_gen(&node_ids, &edges, None, 7); }
        assert_eq!(g.world_of("ip:1.1.1.1"), before);
        // New generation with a new node: it is synced in and the layout wakes.
        node_ids.push("ip:3.3.3.3".to_string());
        edges.push(("proc:a".to_string(), "ip:3.3.3.3".to_string()));
        g.step_gen(&node_ids, &edges, None, 8);
        assert!(!g.is_settled());
        assert!(g.world_of("ip:3.3.3.3") != Vec2::ZERO, "new node must be seeded");
    }

    #[test]
    fn home_pinned_and_positions_finite() {
        let mut g = GraphLayout::new();
        let node_ids = ids(&[HOME_ID, "proc:a", "ip:1.2.3.4", "ip:5.6.7.8"]);
        let edges = vec![
            (HOME_ID.to_string(), "proc:a".to_string()),
            ("proc:a".to_string(), "ip:1.2.3.4".to_string()),
            ("proc:a".to_string(), "ip:5.6.7.8".to_string()),
        ];
        // Relax for many frames — must never explode to NaN/inf.
        for _ in 0..300 {
            g.step(&node_ids, &edges, None);
        }
        assert_eq!(g.world_of(HOME_ID), Vec2::ZERO, "HOME must stay pinned at origin");
        for id in &node_ids {
            let p = g.world_of(id);
            assert!(p.x.is_finite() && p.y.is_finite(), "{id} diverged: {p:?}");
        }
        // Repulsion keeps the two IP nodes apart.
        let sep = (g.world_of("ip:1.2.3.4") - g.world_of("ip:5.6.7.8")).length();
        assert!(sep > 1.0, "sibling IP nodes collapsed together (sep={sep})");
    }

    #[test]
    fn departed_nodes_dropped_new_seeded_offorigin() {
        let mut g = GraphLayout::new();
        g.step(&ids(&[HOME_ID, "ip:a"]), &[], None);
        assert_ne!(g.world_of("ip:a"), Vec2::ZERO, "new node should seed off-origin");
        // Next round without ip:a — it must be dropped (unknown → ZERO default).
        g.step(&ids(&[HOME_ID, "ip:b"]), &[], None);
        assert_eq!(g.world_of("ip:a"), Vec2::ZERO, "departed node should be dropped");
        assert_ne!(g.world_of("ip:b"), Vec2::ZERO);
    }

    #[test]
    fn pinned_node_holds_its_position() {
        let mut g = GraphLayout::new();
        let node_ids = ids(&[HOME_ID, "ip:x", "ip:y"]);
        g.step(&node_ids, &[], None);
        g.set_world("ip:x", Vec2::new(123.0, 45.0));
        for _ in 0..80 {
            g.step(&node_ids, &[], Some("ip:x"));
        }
        let p = g.world_of("ip:x");
        assert!((p.x - 123.0).abs() < 0.001 && (p.y - 45.0).abs() < 0.001,
            "pinned node moved: {p:?}");
    }

    #[test]
    fn outlier_clamp_reels_a_flung_node_back_onto_the_boundary() {
        let mut g = GraphLayout::new();
        let node_ids = ids(&[HOME_ID, "ip:a", "ip:b", "ip:c", "ip:d", "ip:e"]);
        for _ in 0..120 { g.step(&node_ids, &[], None); }
        // Median distance of the settled cluster (non-HOME).
        let mut d: Vec<f32> = node_ids.iter().filter(|id| id.as_str() != HOME_ID)
            .map(|id| g.world_of(id).length()).collect();
        d.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let median = d[d.len() / 2].max(1.0);
        // Fling one node far away, then a single step must clamp it near 1.8×median.
        g.set_world("ip:a", Vec2::new(100_000.0, 0.0));
        g.step(&node_ids, &[], None);
        let far = g.world_of("ip:a").length();
        assert!(far.is_finite(), "clamped node not finite");
        assert!(far <= median * 3.0,
            "outlier not reeled in: dist={far}, median={median}");
    }

    #[test]
    fn bounds_covers_all_nodes() {
        let mut g = GraphLayout::new();
        let node_ids = ids(&[HOME_ID, "ip:a", "ip:b"]);
        for _ in 0..40 { g.step(&node_ids, &[], None); }
        let (min, max) = g.bounds().expect("non-empty layout has bounds");
        for id in &node_ids {
            let p = g.world_of(id);
            assert!(p.x >= min.x - 0.01 && p.x <= max.x + 0.01
                 && p.y >= min.y - 0.01 && p.y <= max.y + 0.01,
                "{id} outside bounds: {p:?} not in [{min:?},{max:?}]");
        }
        // HOME at origin must be inside the box.
        assert!(min.x <= 0.0 && max.x >= 0.0 && min.y <= 0.0 && max.y >= 0.0);
    }
}
