//! Check-ins inside one long-lived connection (DETECTION_BATCH1_PLAN §7
//! "beacon detection inside persistent flows").
//!
//! The honeypot heuristic's BEACON looks at *new connections* arriving on a
//! timer. A remote-control implant often keeps one connection open instead and
//! sends a small, same-sized message on a fixed clock. ETW gives each
//! connection's sent bytes per poll; this keeps the last few send times and
//! sizes per connection and says when they are regular.
//!
//! It is an evidence fact, never an alarm: every chat app, game launcher and
//! push service keeps a heartbeat exactly like this. The ledger states it for a
//! signed program and weighs it against an unsigned one (`evidence.rs`).
//!
//! Pure; bounded (`MAX_FLOWS` connections × `KEEP` sends).

use std::collections::{HashMap, VecDeque};

use crate::core::models::ConnectionKey;

/// Sends closer together than this are one burst (one poll can split one).
const BURST_GAP_SECS: f64 = 1.5;
/// Sends kept per connection.
const KEEP: usize = 16;
/// Regular sends needed before anything is said.
pub const MIN_SENDS: usize = 10;
/// The clock range judged: below it, polling jitter dominates; above it,
/// it would take hours to see ten.
const MIN_PERIOD: f64 = 10.0;
const MAX_PERIOD: f64 = 900.0;
/// Regular: every gap within this share of the median gap.
const GAP_TOLERANCE: f64 = 0.2;
/// Small: every burst at most this many bytes, and sizes alike.
const MAX_BURST_BYTES: u64 = 4096;
const SIZE_TOLERANCE: f64 = 0.5;
const MAX_FLOWS: usize = 4096;

#[derive(Debug, Default)]
struct Flow {
    /// (start, bytes) of recent send bursts, oldest first.
    bursts: VecDeque<(f64, u64)>,
    /// A cadence was found at the last judgement.
    regular: bool,
}

/// A regular check-in found on one connection.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Cadence {
    /// Median seconds between sends.
    pub every: f64,
    /// Sends it is based on.
    pub sends: usize,
    /// Median bytes per send.
    pub bytes: u64,
}

#[derive(Debug, Default)]
pub struct BeaconWatch {
    flows: HashMap<ConnectionKey, Flow>,
}

impl BeaconWatch {
    /// `tx` bytes left on `key` at `now` (one ETW drain's delta). True when
    /// the connection started or stopped looking regular (re-weigh it).
    /// Judged only once a connection has `MIN_SENDS` sends (≤ 16 kept: cheap).
    pub fn observe(&mut self, key: &ConnectionKey, tx: u64, now: f64) -> bool {
        if tx == 0 { return false; }
        if !self.flows.contains_key(key) && self.flows.len() >= MAX_FLOWS { return false; }
        let f = self.flows.entry(key.clone()).or_default();
        match f.bursts.back_mut() {
            // The previous burst grew: its size changed, judge again below.
            Some((start, bytes)) if now - *start < BURST_GAP_SECS => *bytes = bytes.saturating_add(tx),
            _ => {
                f.bursts.push_back((now, tx));
                if f.bursts.len() > KEEP { f.bursts.pop_front(); }
            }
        }
        if f.bursts.len() < MIN_SENDS && !f.regular { return false; }
        let regular = judge(&f.bursts).is_some();
        let flipped = regular != f.regular;
        f.regular = regular;
        flipped
    }

    /// The connection closed.
    pub fn end(&mut self, key: &ConnectionKey) { self.flows.remove(key); }

    /// Is this connection checking in on a clock?
    pub fn cadence(&self, key: &ConnectionKey) -> Option<Cadence> {
        judge(&self.flows.get(key)?.bursts)
    }

    pub fn len(&self) -> usize { self.flows.len() }
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

/// Pure: regular, small, alike — or nothing.
fn judge(b: &VecDeque<(f64, u64)>) -> Option<Cadence> {
    if b.len() < MIN_SENDS { return None; }
    let gaps: Vec<f64> = b.iter().zip(b.iter().skip(1)).map(|(x, y)| y.0 - x.0).collect();
    let every = median(&mut gaps.clone());
    if !(MIN_PERIOD..=MAX_PERIOD).contains(&every) { return None; }
    if gaps.iter().any(|g| (g - every).abs() > every * GAP_TOLERANCE) { return None; }
    let mut sizes: Vec<f64> = b.iter().map(|x| x.1 as f64).collect();
    if sizes.iter().any(|&s| s > MAX_BURST_BYTES as f64) { return None; }
    let typical = median(&mut sizes);
    if sizes.iter().any(|&s| (s - typical).abs() > typical.max(1.0) * SIZE_TOLERANCE) { return None; }
    Some(Cadence { every, sends: b.len(), bytes: typical as u64 })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(n: u16) -> ConnectionKey {
        ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: n,
                        remote_addr: "203.0.113.7".into(), remote_port: 443 }
    }

    #[test]
    fn a_small_send_every_thirty_seconds_is_a_cadence() {
        let mut w = BeaconWatch::default();
        let k = key(1);
        for i in 0..12 {
            let t = 1000.0 + i as f64 * 30.0 + if i % 2 == 0 { 0.4 } else { -0.3 }; // poll jitter
            w.observe(&k, 180 + (i % 3) as u64 * 10, t);
            w.observe(&k, 20, t + 0.3); // the same burst split over two polls
        }
        let c = w.cadence(&k).expect("regular");
        assert!((c.every - 30.0).abs() < 1.5, "{c:?}");
        assert_eq!(c.sends, 12);
        assert!(c.bytes >= 200 && c.bytes <= 230, "{c:?}");
        w.end(&k);
        assert_eq!(w.cadence(&k), None);
    }

    #[test]
    fn ordinary_traffic_is_not_a_cadence() {
        let mut w = BeaconWatch::default();
        // Too few sends.
        let k = key(2);
        for i in 0..5 { w.observe(&k, 100, i as f64 * 30.0); }
        assert_eq!(w.cadence(&k), None);
        // Irregular gaps (browsing).
        let k = key(3);
        let mut t = 0.0;
        for i in 0..14 { t += [12.0, 40.0, 15.0, 90.0, 22.0][i % 5]; w.observe(&k, 300, t); }
        assert_eq!(w.cadence(&k), None);
        // Regular but large (a video stream's chunks).
        let k = key(4);
        for i in 0..14 { w.observe(&k, 200_000, i as f64 * 20.0); }
        assert_eq!(w.cadence(&k), None);
        // Regular but sizes all over the place.
        let k = key(5);
        for i in 0..14 { w.observe(&k, [100, 3000, 400][i % 3], i as f64 * 20.0); }
        assert_eq!(w.cadence(&k), None);
        // Faster than polling can judge.
        let k = key(6);
        for i in 0..14 { w.observe(&k, 100, i as f64 * 3.0); }
        assert_eq!(w.cadence(&k), None);
    }

    #[test]
    fn it_stays_bounded() {
        let mut w = BeaconWatch::default();
        for n in 0..(MAX_FLOWS + 10) { w.observe(&key((n % 60000) as u16).clone_with(n), 10, 0.0); }
        assert!(w.len() <= MAX_FLOWS);
        let k = key(7);
        for i in 0..100 { w.observe(&k, 10, i as f64 * 20.0); }
        assert!(w.flows.get(&k).map_or(true, |f| f.bursts.len() <= KEEP));
    }

    trait CloneWith { fn clone_with(&self, n: usize) -> ConnectionKey; }
    impl CloneWith for ConnectionKey {
        fn clone_with(&self, n: usize) -> ConnectionKey {
            let mut k = self.clone();
            k.remote_addr = format!("198.51.{}.{}", n / 256 % 256, n % 256);
            k
        }
    }
}
