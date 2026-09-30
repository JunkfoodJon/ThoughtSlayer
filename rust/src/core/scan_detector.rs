//! Port-scan and port-sweep detection.
//!
//! **Outbound sweep**: this machine contacts many distinct ports on the same
//!   remote IP within a short window (e.g. a process performing a port scan).
//!
//! **Inbound scan**: a single remote IP contacts many distinct local ports
//!   within a short window (e.g. an external host probing open services).

use std::collections::{HashMap, HashSet};

/// Per-IP record of (port, timestamp) observations.
type PortLog = Vec<(u16, f64)>;

pub struct ScanDetector {
    /// remote_ip → [(remote_port, timestamp)] for outbound connections.
    out_ports: HashMap<String, PortLog>,
    /// remote_ip → [(local_port, timestamp)] for inbound connections.
    in_ports: HashMap<String, PortLog>,

    /// Sliding-window duration in seconds. Default: 30.
    pub window_secs: f64,
    /// Unique port threshold for an outbound sweep alert. Default: 5.
    pub out_threshold: usize,
    /// Unique port threshold for an inbound scan alert. Default: 5.
    pub in_threshold: usize,

    /// IPs that have already triggered an outbound-sweep alert (suppresses repeats).
    alerted_out: HashSet<String>,
    /// IPs that have already triggered an inbound-scan alert.
    alerted_in: HashSet<String>,
}

impl ScanDetector {
    pub fn new() -> Self {
        Self {
            out_ports:     HashMap::new(),
            in_ports:      HashMap::new(),
            window_secs:   30.0,
            out_threshold: 5,
            in_threshold:  5,
            alerted_out:   HashSet::new(),
            alerted_in:    HashSet::new(),
        }
    }

    /// Record a new outbound connection to `(remote_ip, remote_port)`.
    ///
    /// Returns `Some(alert_message)` the first time a sweep threshold is crossed
    /// for this IP in the current window.
    pub fn observe_outbound(&mut self, remote_ip: &str, remote_port: u16, ts: f64) -> Option<String> {
        let entry = self.out_ports.entry(remote_ip.to_string()).or_default();
        entry.push((remote_port, ts));
        Self::prune_entry(entry, ts, self.window_secs);

        let unique: HashSet<u16> = entry.iter().map(|&(p, _)| p).collect();
        let count = unique.len();

        if count >= self.out_threshold {
            if !self.alerted_out.contains(remote_ip) {
                self.alerted_out.insert(remote_ip.to_string());
                let mut ports: Vec<u16> = unique.into_iter().collect();
                ports.sort_unstable();
                let port_list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                return Some(format!(
                    "SWEEP: {} distinct ports contacted on {} in {}s — [{}]",
                    count, remote_ip, self.window_secs as u32, port_list
                ));
            }
        } else {
            // Window has shrunk below threshold — reset so next spike re-alerts.
            self.alerted_out.remove(remote_ip);
        }
        None
    }

    /// Record a new inbound connection from `remote_ip` to `local_port`.
    ///
    /// Returns `Some(alert_message)` the first time a scan threshold is crossed.
    pub fn observe_inbound(&mut self, remote_ip: &str, local_port: u16, ts: f64) -> Option<String> {
        let entry = self.in_ports.entry(remote_ip.to_string()).or_default();
        entry.push((local_port, ts));
        Self::prune_entry(entry, ts, self.window_secs);

        let unique: HashSet<u16> = entry.iter().map(|&(p, _)| p).collect();
        let count = unique.len();

        if count >= self.in_threshold {
            if !self.alerted_in.contains(remote_ip) {
                self.alerted_in.insert(remote_ip.to_string());
                let mut ports: Vec<u16> = unique.into_iter().collect();
                ports.sort_unstable();
                let port_list = ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", ");
                return Some(format!(
                    "SCAN: {} probed {} of our ports in {}s — [{}]",
                    remote_ip, count, self.window_secs as u32, port_list
                ));
            }
        } else {
            self.alerted_in.remove(remote_ip);
        }
        None
    }

    /// Evict stale entries. Call periodically (e.g. every 10 s).
    pub fn prune_all(&mut self, now: f64) {
        let window = self.window_secs;
        self.out_ports.retain(|_, v| { Self::prune_entry(v, now, window); !v.is_empty() });
        self.in_ports.retain(|_, v|  { Self::prune_entry(v, now, window); !v.is_empty() });
    }

    fn prune_entry(log: &mut PortLog, now: f64, window: f64) {
        log.retain(|&(_, t)| now - t <= window);
    }
}
