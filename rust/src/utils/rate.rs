//! Bytes per second over a steady window.
//!
//! ETW delivers byte counts in bursts (about once a second). Sampling totals
//! every half second therefore reads 0, then double, then 0 — motion that
//! blinks and a "busy" signal that is half wrong. A `RateWindow` measures each
//! key over at least `window` seconds (long enough to always contain a burst)
//! and holds that rate until the next window closes.

use std::collections::HashMap;
use std::hash::Hash;

pub struct RateWindow<K: Hash + Eq + Clone> {
    window: f64,
    /// When the current window opened (0 = never).
    at:     f64,
    prev:   HashMap<K, (u64, u64)>,
    rates:  HashMap<K, (f32, f32)>,
}

impl<K: Hash + Eq + Clone> RateWindow<K> {
    pub fn new(window: f64) -> Self {
        Self { window, at: 0.0, prev: HashMap::new(), rates: HashMap::new() }
    }

    /// Time to feed fresh totals? (Callers build totals only then.)
    pub fn due(&self, now: f64) -> bool {
        self.at == 0.0 || now - self.at >= self.window || now < self.at
    }

    /// Close the window with the current (tx, rx) totals per key. Keys first
    /// seen in this window get a rate at the next one. Totals that went down
    /// (a record replaced) count as nothing sent, never as a negative rate.
    pub fn update(&mut self, now: f64, totals: impl IntoIterator<Item = (K, (u64, u64))>) {
        let dt = (now - self.at) as f32;
        let measured = self.at > 0.0 && dt > 0.0;
        let mut next = HashMap::new();
        let mut rates = HashMap::new();
        for (k, (tx, rx)) in totals {
            if measured {
                if let Some(&(ptx, prx)) = self.prev.get(&k) {
                    let up = tx.saturating_sub(ptx) as f32 / dt;
                    let down = rx.saturating_sub(prx) as f32 / dt;
                    if up + down > 0.0 { rates.insert(k.clone(), (up, down)); }
                }
            }
            next.insert(k, (tx, rx));
        }
        self.prev = next;
        self.rates = rates;
        self.at = now;
    }

    /// (up, down) bytes/s for `k` over the last closed window; 0 if idle.
    pub fn get(&self, k: &K) -> (f32, f32) {
        self.rates.get(k).copied().unwrap_or((0.0, 0.0))
    }

    /// Start over (e.g. a different program was put in focus).
    pub fn clear(&mut self) {
        self.at = 0.0;
        self.prev.clear();
        self.rates.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bursts_read_as_a_steady_rate() {
        // 1000 bytes arrive once a second, in a burst.
        let mut w: RateWindow<&str> = RateWindow::new(2.0);
        let total = |t: f64| (((t + 0.001).floor()) as u64) * 1000;
        let mut seen = Vec::new();
        let mut t = 1.0;
        while t <= 12.0 {
            if w.due(t) { w.update(t, [("a", (total(t), 0))]); }
            if t >= 4.0 { seen.push(w.get(&"a").0); }
            t += 0.5;
        }
        // Every reading after the first window: ~1000 B/s, never 0, never 2000.
        assert!(seen.iter().all(|&r| (r - 1000.0).abs() < 1.0), "{seen:?}");
    }

    #[test]
    fn new_keys_idle_keys_and_resets() {
        let mut w: RateWindow<u32> = RateWindow::new(2.0);
        assert!(w.due(10.0));
        w.update(10.0, [(1, (100, 100))]);
        assert!(!w.due(11.0), "window still open");
        assert_eq!(w.get(&1), (0.0, 0.0), "no rate before a full window");
        w.update(12.0, [(1, (300, 500)), (2, (50, 0))]);
        assert_eq!(w.get(&1), (100.0, 200.0));
        assert_eq!(w.get(&2), (0.0, 0.0), "first seen in this window");
        w.update(14.0, [(1, (300, 500)), (2, (10, 0))]);
        assert_eq!(w.get(&1), (0.0, 0.0), "idle");
        assert_eq!(w.get(&2), (0.0, 0.0), "totals went down: nothing, not negative");
        w.clear();
        assert!(w.due(14.5), "cleared: due at once");
    }
}
