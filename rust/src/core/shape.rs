//! Traffic shape: who spoke first (DETECTION_BATCH1_PLAN §7 "traffic-shape
//! protocol inference").
//!
//! HTTPS and HTTP are client-first: the browser sends its hello / request,
//! then the server answers. A server that talks first on port 443 or 80 is
//! some other protocol wearing the web's port (SSH banners, custom remote
//! control) — the trick of hiding a tunnel where firewalls let traffic out
//! (ATT&CK T1571 / T1001).
//!
//! Judged from ETW timestamps, not arrival order (per-CPU buffers can hand a
//! later event over first): the earliest send and the earliest receive of a
//! connection, and a verdict only once **both** have been seen. So a
//! connection that never sends (an idle preconnect the server times out, a
//! server's goodbye arriving after the close) never gets one.
//!
//! Only connections first seen as they opened are followed (`observe`'s
//! `fresh`, from the caller): one already open at start would be seen
//! mid-stream. A closed connection leaves a short tombstone so its late bytes
//! can't start it again. Pure; bounded (`MAX_FLOWS`, pruned of tombstones and
//! stale undecided entries, never of live verdicts; full = new ones missed).

use std::collections::HashMap;

use crate::core::models::ConnectionKey;

/// Ports whose protocols are client-first.
pub const WEB_PORTS: [u16; 2] = [443, 80];
/// A connection first seen this long after the session started was seen opening.
pub const FRESH_AFTER_SECS: f64 = 5.0;
const MAX_FLOWS: usize = 8192;
/// A closed connection's tombstone is kept this long (ETW is ~1 s late).
const TOMBSTONE_SECS: f64 = 60.0;
/// An entry still missing one direction after this long is dropped when pruning.
const UNDECIDED_SECS: f64 = 120.0;

#[derive(Debug, Clone, Copy, Default)]
struct Flow {
    /// Earliest send / receive (ETW timestamps; 0 = not seen).
    tx_at:  i64,
    rx_at:  i64,
    /// UNIX seconds: first seen, closed.
    born:   f64,
    closed: Option<f64>,
}

impl Flow {
    fn verdict(&self) -> Option<bool> {
        (self.tx_at != 0 && self.rx_at != 0).then_some(self.rx_at < self.tx_at)
    }
}

#[derive(Debug, Default)]
pub struct ShapeWatch {
    flows: HashMap<ConnectionKey, Flow>,
}

impl ShapeWatch {
    /// A byte delta for `key` (earliest send / receive in it, 0 = none).
    /// `fresh`: the connection is known to have opened while watching.
    /// True when this delta settled a server-first verdict (re-weigh it).
    pub fn observe(&mut self, key: &ConnectionKey, tx_at: i64, rx_at: i64, fresh: bool, now: f64) -> bool {
        if key.protocol != "TCP" || !WEB_PORTS.contains(&key.remote_port) { return false; }
        if !self.flows.contains_key(key) {
            if !fresh { return false; }
            if self.flows.len() >= MAX_FLOWS { self.prune(now); }
            if self.flows.len() >= MAX_FLOWS { return false; } // full: miss it, never guess
            self.flows.insert(key.clone(), Flow { born: now, ..Default::default() });
        }
        let f = self.flows.get_mut(key).expect("present");
        if f.closed.is_some() { return false; }
        let before = f.verdict();
        let earliest = |cur: &mut i64, t: i64| if t != 0 && (*cur == 0 || t < *cur) { *cur = t };
        earliest(&mut f.tx_at, tx_at);
        earliest(&mut f.rx_at, rx_at);
        before.is_none() && f.verdict() == Some(true)
    }

    /// Did the server speak first (None: not settled, or not followed)?
    pub fn server_first(&self, key: &ConnectionKey) -> Option<bool> {
        self.flows.get(key).filter(|f| f.closed.is_none()).and_then(Flow::verdict)
    }

    /// The connection closed: keep a tombstone so late bytes are ignored.
    pub fn end(&mut self, key: &ConnectionKey, now: f64) {
        if let Some(f) = self.flows.get_mut(key) { f.closed = Some(now); }
    }

    fn prune(&mut self, now: f64) {
        self.flows.retain(|_, f| match f.closed {
            Some(c) => now - c < TOMBSTONE_SECS,
            None => f.verdict().is_some() || now - f.born < UNDECIDED_SECS,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16, proto: &str) -> ConnectionKey {
        ConnectionKey { protocol: proto.into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: 50000,
                        remote_addr: "203.0.113.7".into(), remote_port: port }
    }

    #[test]
    fn a_verdict_needs_both_directions_and_follows_the_timestamps() {
        let mut s = ShapeWatch::default();
        let k = key(443, "TCP");
        // The server's greeting is handed over first, alone: no verdict yet.
        assert!(!s.observe(&k, 0, 100, true, 0.0));
        assert_eq!(s.server_first(&k), None);
        // The client's reply, later in time: server-first, settled once.
        assert!(s.observe(&k, 140, 0, true, 0.1));
        assert_eq!(s.server_first(&k), Some(true));
        assert!(!s.observe(&k, 200, 210, true, 0.2), "settled only once");
        // Delivered out of order: the receive arrives first, but the send is older.
        let h = key(80, "TCP");
        s.observe(&h, 0, 300, true, 0.0);
        assert!(!s.observe(&h, 250, 0, true, 0.1));
        assert_eq!(s.server_first(&h), Some(false), "client first, as HTTP should be");
    }

    #[test]
    fn what_cant_be_judged_never_is() {
        let mut s = ShapeWatch::default();
        // Already open at start: not followed.
        let old = key(443, "TCP");
        s.observe(&old, 0, 50, false, 0.0);
        s.observe(&old, 60, 0, true, 1.0);
        assert_eq!(s.server_first(&old), None, "first seen mid-stream: never judged");
        // A preconnect the server times out (it sends, the client never does).
        let mut idle = key(80, "TCP");
        idle.local_port = 50001;
        s.observe(&idle, 0, 70, true, 0.0);
        assert_eq!(s.server_first(&idle), None);
        // Closed, then the server's goodbye arrives late: ignored.
        let mut k = key(443, "TCP");
        k.local_port = 50002;
        s.observe(&k, 10, 20, true, 0.0);
        s.end(&k, 5.0);
        assert!(!s.observe(&k, 0, 5, true, 5.5));
        assert_eq!(s.server_first(&k), None);
        // Other ports and UDP (QUIC) aren't judged.
        assert!(!s.observe(&key(22, "TCP"), 2, 1, true, 0.0));
        assert!(!s.observe(&key(443, "UDP"), 2, 1, true, 0.0));
    }

    #[test]
    fn it_stays_bounded_and_keeps_live_verdicts() {
        let mut s = ShapeWatch::default();
        let mut live = key(443, "TCP");
        live.remote_addr = "192.0.2.1".into();
        s.observe(&live, 1, 2, true, 0.0);
        for p in 0..(MAX_FLOWS as u32 + 10) {
            let mut k = key(443, "TCP");
            k.local_port = (p % 60_000) as u16;
            k.remote_addr = format!("198.51.{}.{}", p / 256 % 256, p % 256);
            s.observe(&k, 0, 5, true, 1000.0); // undecided, aging
        }
        assert!(s.flows.len() <= MAX_FLOWS);
        assert_eq!(s.server_first(&live), Some(false), "a live verdict survives pruning");
    }
}
