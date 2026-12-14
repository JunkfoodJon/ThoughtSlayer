//! Time scrubber (INTELLIGENCE_BATCH2 G7, BATCH4): what was connected at a
//! past moment, from the connection log the app already keeps — nothing new
//! is recorded. Pure: which entries were open at `t`, and a per-bucket
//! histogram of when connections opened (the strip under MONITOR's bar).
//!
//! The log is a ring (`connection_log::MAX_ENTRIES`), so it may not reach back
//! 24 hours: `reach` says how far it does, and the strip shows the rest empty
//! rather than pretending nothing happened.

use std::collections::HashMap;

use crate::core::connection_log::LogEntry;
use crate::core::models::Classification;

/// At most this many rows in a replayed moment.
pub const MAX_ROWS: usize = 5_000;
/// The scrubber's window.
pub const WINDOW_SECS: f64 = 24.0 * 3600.0;

/// One histogram bucket: connections that opened in it, and how many of
/// those were FOE.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Bucket {
    pub opened: u32,
    pub foes:   u32,
}

/// The log going quiet this long means the app wasn't running.
const RUN_GAP_SECS: f64 = 15.0 * 60.0;

/// When an entry ended. A closed one: opened + its duration. One still open
/// in this session: `now`. One left "open" by an earlier run (the app ended
/// without closing it) has no recorded end: the last thing that run logged
/// (`run_end`) is the latest it can be said to have lasted.
fn end_of(e: &LogEntry, run_end: f64, session_start: f64, now: f64) -> f64 {
    if !e.still_active { e.timestamp + e.duration.max(0.0) }
    else if e.timestamp < session_start { run_end.min(session_start) }
    else { now }
}

/// For each entry, the last timestamp of its run (the entries up to the next
/// quiet gap of `RUN_GAP_SECS`). Entries are in time order.
fn run_ends(ts: &[f64]) -> Vec<f64> {
    let mut out = vec![0.0; ts.len()];
    let mut end = f64::INFINITY;
    for i in (0..ts.len()).rev() {
        if i + 1 == ts.len() || ts[i + 1] - ts[i] >= RUN_GAP_SECS { end = ts[i]; }
        out[i] = end;
    }
    out
}

/// The entries open at `t` (opened at or before it, not yet ended), newest
/// entry per connection, at most `MAX_ROWS` (newest first). The newest entry
/// for a 5-tuple at or before `t` decides: if it had ended, an older entry
/// for the same tuple (a leftover of an earlier run) isn't shown in its place.
pub fn open_at<'a>(entries: impl DoubleEndedIterator<Item = &'a LogEntry>, t: f64, session_start: f64, now: f64) -> Vec<&'a LogEntry> {
    let all: Vec<&LogEntry> = entries.collect();
    let ends = run_ends(&all.iter().map(|e| e.timestamp).collect::<Vec<_>>());
    let mut seen: HashMap<(&str, u16, &str, u16, &str), ()> = HashMap::new();
    let mut out = Vec::new();
    // Newest first: a 5-tuple reused later is the later connection.
    for (i, e) in all.iter().enumerate().rev() {
        let e: &'a LogEntry = e;
        if e.timestamp > t { continue; }
        let k = (e.remote_addr.as_str(), e.remote_port, e.local_addr.as_str(), e.local_port, e.protocol.as_str());
        if seen.insert(k, ()).is_some() { continue; }
        // A zero-length entry (opened and closed between polls) counts for one poll.
        if end_of(e, ends[i], session_start, now).max(e.timestamp + 1.0) < t { continue; }
        out.push(e);
        if out.len() >= MAX_ROWS { break; }
    }
    out
}

/// A row's verdict reason marks it as replayed (`verdict_then`'s words).
pub fn is_replayed(reason: &str) -> bool { reason.starts_with("replayed from the connection log") }

/// The verdict a replayed row shows, and the words that say which it is:
/// the one at the time when the entry recorded it, else today's (entries
/// logged before it was recorded), said plainly.
pub fn verdict_then(e: &LogEntry) -> (Classification, &'static str) {
    match e.cls_then {
        Some(c) => (c, "replayed from the connection log \u{2014} the verdict at the time"),
        None => (e.classification, "replayed from the connection log \u{2014} today's verdict (this entry didn't record the one at the time)"),
    }
}

/// The file and signer a replayed row shows: the file the entry recorded,
/// with `signing`'s answer for that same path (signed, signer, pending) —
/// nothing for an entry that recorded none, never the file of whatever
/// program of the same name runs today.
pub fn identity_then(e: &LogEntry, signing: impl FnOnce(&str) -> (bool, String, bool)) -> (String, bool, String, bool) {
    if e.process_path.is_empty() { return (String::new(), false, String::new(), false); }
    let (signed, signer, pending) = signing(&e.process_path);
    (e.process_path.clone(), signed, signer, pending)
}

/// Connections opened per bucket over [t0, t1), `n` buckets.
pub fn histogram<'a>(entries: impl Iterator<Item = &'a LogEntry>, t0: f64, t1: f64, n: usize) -> Vec<Bucket> {
    let mut b = vec![Bucket::default(); n.max(1)];
    let w = (t1 - t0) / b.len() as f64;
    if w <= 0.0 { return b; }
    for e in entries {
        if e.timestamp < t0 || e.timestamp >= t1 { continue; }
        let i = (((e.timestamp - t0) / w) as usize).min(b.len() - 1);
        b[i].opened += 1;
        if verdict_then(e).0 == Classification::Foe { b[i].foes += 1; }
    }
    b
}

/// The oldest moment the log still covers (None: empty).
pub fn reach<'a>(mut entries: impl Iterator<Item = &'a LogEntry>) -> Option<f64> {
    entries.next().map(|e| e.timestamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::connection_log::ConnectionLog;
    use crate::core::models::ConnectionKey;

    fn key(ip: &str, lport: u16) -> ConnectionKey {
        ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: lport, remote_addr: ip.into(), remote_port: 443 }
    }

    /// A log with entries at fixed times (the log stamps "now"; tests set them).
    fn log(rows: &[(&str, u16, f64, f64, bool, Classification)]) -> ConnectionLog {
        let mut l = ConnectionLog::new();
        for (ip, lport, _, _, _, cls) in rows { l.add(&key(ip, *lport), 10, "ESTABLISHED", "app.exe", "", *cls); }
        for (e, (_, _, at, dur, active, _)) in l.entries_mut_for_tests().iter_mut().zip(rows) {
            e.timestamp = *at; e.duration = *dur; e.still_active = *active;
        }
        l
    }

    #[test]
    fn a_moment_shows_what_was_open_then() {
        let l = log(&[
            ("4.4.4.4", 4, 10.0, 0.0, true, Classification::Unknown),     // left open by an earlier run…
            ("5.5.5.5", 5, 30.0, 1.0, false, Classification::Unknown),    // …which last logged at 30
            ("1.1.1.1", 1, 100.0 + RUN_GAP_SECS, 50.0, false, Classification::Unknown),
            ("2.2.2.2", 2, 120.0 + RUN_GAP_SECS, 0.0, false, Classification::Foe),
            ("3.3.3.3", 3, 200.0 + RUN_GAP_SECS, 0.0, true, Classification::Unknown),
        ]);
        let g = RUN_GAP_SECS;
        let session = 90.0 + g;
        let ips = |t: f64| { let mut v: Vec<String> = open_at(l.entries().iter(), t, session, 300.0 + g).iter().map(|e| e.remote_addr.clone()).collect(); v.sort(); v };
        assert_eq!(ips(120.5 + g), vec!["1.1.1.1", "2.2.2.2"], "a blip counts for its poll");
        assert_eq!(ips(160.0 + g), Vec::<String>::new());
        assert_eq!(ips(250.0 + g), vec!["3.3.3.3"], "still open");
        assert_eq!(ips(25.0), vec!["4.4.4.4"], "within its own run");
        assert!(ips(60.0).is_empty(), "a leftover isn't claimed open after its run's last activity");
    }

    /// BATCH4 second audit #17: an earlier run's leftover isn't shown open
    /// after the newer entry for the same connection closed.
    #[test]
    fn the_newest_entry_for_a_connection_decides() {
        let l = log(&[
            ("1.1.1.1", 1, 10.0, 0.0, true, Classification::Unknown),    // run 1's leftover, never closed
            ("1.1.1.1", 1, 20.0, 5.0, false, Classification::Unknown),   // run 2 (restarted < 15 min later): closed at 25
            ("9.9.9.9", 9, 100.0, 0.0, false, Classification::Unknown),  // run 2's last activity
        ]);
        let session = 100.0 + RUN_GAP_SECS; // both runs are earlier ones
        let at = |t: f64| open_at(l.entries().iter(), t, session, session + 50.0).iter().map(|e| e.timestamp).collect::<Vec<_>>();
        assert!(at(40.0).is_empty(), "closed at 25: the leftover from 10 isn't shown instead");
        assert_eq!(at(22.0), vec![20.0]);
        assert_eq!(at(15.0), vec![10.0], "before the newer entry, the leftover was the open one");
    }

    /// BATCH4 second audit #9 and #16: replay shows the verdict at the time
    /// (or says it is today's) and only a file the entry recorded.
    #[test]
    fn replay_shows_what_was_recorded_then() {
        let mut l = log(&[("1.1.1.1", 1, 10.0, 0.0, false, Classification::Foe), ("2.2.2.2", 2, 20.0, 0.0, false, Classification::Unknown)]);
        l.reclassify("1.1.1.1", Classification::Unknown);
        let e = l.entries()[0].clone();
        assert_eq!(verdict_then(&e).0, Classification::Foe, "rewritten today, still FOE then");
        assert_eq!(histogram(l.entries().iter(), 0.0, 40.0, 2)[0].foes, 1);
        let mut old = e.clone();
        old.cls_then = None;
        let (c, words) = verdict_then(&old);
        assert_eq!(c, Classification::Unknown);
        assert!(words.contains("today's verdict"), "{words}");
        // No recorded path: no file and no signer, and the signer isn't even asked.
        assert_eq!(identity_then(&e, |_| panic!("not asked")), (String::new(), false, String::new(), false));
        l.entries_mut_for_tests()[1].process_path = r"C:\x\a.exe".into();
        let got = identity_then(&l.entries()[1], |p| (true, format!("signer of {p}"), false));
        assert_eq!(got.0, r"C:\x\a.exe");
        assert_eq!(got.2, r"signer of C:\x\a.exe");
    }

    #[test]
    fn a_reused_connection_is_the_newer_one_and_the_histogram_counts_foes() {
        let l = log(&[
            ("1.1.1.1", 1, 100.0, 100.0, false, Classification::Unknown),
            ("1.1.1.1", 1, 150.0, 100.0, false, Classification::Foe),
        ]);
        let at = open_at(l.entries().iter(), 160.0, 0.0, 400.0);
        assert_eq!(at.len(), 1);
        assert_eq!(at[0].classification, Classification::Foe);
        let h = histogram(l.entries().iter(), 0.0, 200.0, 4);
        assert_eq!(h[2], Bucket { opened: 1, foes: 0 });
        assert_eq!(h[3], Bucket { opened: 1, foes: 1 });
        assert_eq!(reach(l.entries().iter()), Some(100.0));
    }
}
