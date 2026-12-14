//! Totals for the long unattended run (`tools/preview/soak.ps1`): the share
//! of outside connections judged ROUTINE, and how many programs were NEW
//! TODAY. Only the preview harness's `soak` hook feeds it.

use std::collections::HashMap;

use crate::core::models::{Classification, ConnectionKey};
use crate::utils::net::is_local_ip;

/// Distinct connections counted, so a very long run can't grow without limit.
const MAX_CONNECTIONS: usize = 100_000;

/// What a connection was judged, as far as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    Friend,
    Foe,
    Routine,
    /// UNKNOWN, judged, and not ROUTINE.
    NotRoutine,
    /// Still being checked when it was last seen.
    Pending,
}

/// A connection's verdict from what its row says.
pub fn judged(class: Classification, assessed: bool, routine: bool) -> Judged {
    match class {
        Classification::Friend => Judged::Friend,
        Classification::Foe => Judged::Foe,
        Classification::Unknown if !assessed => Judged::Pending,
        Classification::Unknown if routine => Judged::Routine,
        Classification::Unknown => Judged::NotRoutine,
    }
}

/// Does `remote` lead off this network? (Listeners and UDP endpoints have no
/// remote end; local peers aren't what ROUTINE is about.)
pub fn outside(remote: &str) -> bool {
    !remote.is_empty() && remote != "*" && !is_local_ip(remote)
}

#[derive(Debug, Default)]
pub struct Tally {
    seen: HashMap<ConnectionKey, Judged>,
    /// New connections not counted because the limit was reached.
    over: usize,
}

impl Tally {
    /// A row as it stands now; its latest verdict is the one counted.
    pub fn observe(&mut self, key: &ConnectionKey, verdict: Judged) {
        if !outside(&key.remote_addr) { return; }
        if let Some(v) = self.seen.get_mut(key) { *v = verdict; }
        else if self.seen.len() < MAX_CONNECTIONS { self.seen.insert(key.clone(), verdict); }
        else { self.over += 1; }
    }

    /// The report lines. `new_programs` = programs NEW TODAY noted for the
    /// first time during the run, `today` = all of today's.
    pub fn report(&self, new_programs: usize, today: usize) -> String {
        let count = |j| self.seen.values().filter(|v| **v == j).count();
        let total = self.seen.len();
        let routine = count(Judged::Routine);
        let share = if total == 0 { 0.0 } else { 100.0 * routine as f64 / total as f64 };
        let mut out = format!(
            "ROUTINE  {share:.1}% of {total} outside connection(s): routine {routine}, not routine {}, friend {}, foe {}, still being checked {}",
            count(Judged::NotRoutine), count(Judged::Friend), count(Judged::Foe), count(Judged::Pending));
        if self.over > 0 { out.push_str(&format!(" ({} more not counted)", self.over)); }
        out.push_str(&format!("\nNEW TODAY  {new_programs} program(s) first seen during the run; {today} program(s) new today in all\n"));
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16, remote: &str) -> ConnectionKey {
        ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: port,
                        remote_addr: remote.into(), remote_port: 443 }
    }

    #[test]
    fn a_verdict_is_read_from_the_row() {
        assert_eq!(judged(Classification::Friend, true, true), Judged::Friend);
        assert_eq!(judged(Classification::Foe, false, false), Judged::Foe);
        assert_eq!(judged(Classification::Unknown, false, false), Judged::Pending);
        assert_eq!(judged(Classification::Unknown, true, true), Judged::Routine);
        assert_eq!(judged(Classification::Unknown, true, false), Judged::NotRoutine);
    }

    #[test]
    fn each_outside_connection_counts_once_at_its_last_verdict() {
        let mut t = Tally::default();
        t.observe(&key(1, "93.184.216.34"), Judged::Pending);
        t.observe(&key(1, "93.184.216.34"), Judged::Routine);
        t.observe(&key(2, "1.1.1.1"), Judged::NotRoutine);
        t.observe(&key(3, "8.8.8.8"), Judged::Friend);
        t.observe(&key(4, "192.168.1.20"), Judged::Routine);
        t.observe(&key(5, "127.0.0.1"), Judged::Routine);
        t.observe(&key(6, ""), Judged::Routine);
        let r = t.report(2, 5);
        assert!(r.starts_with("ROUTINE  33.3% of 3 outside connection(s): routine 1, not routine 1, friend 1, foe 0, still being checked 0"), "{r}");
        assert!(r.contains("NEW TODAY  2 program(s) first seen during the run; 5 program(s) new today in all"), "{r}");
        assert!(Tally::default().report(0, 0).starts_with("ROUTINE  0.0% of 0 "));
    }
}
