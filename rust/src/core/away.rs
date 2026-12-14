//! While nobody was at the keyboard (DETECTION_BATCH1_PLAN §7 "idle-user
//! egress").
//!
//! C6 (`intent.rs`) judges one connection: were you using *that* program?
//! This is the machine-wide view: after 10 minutes with no keyboard or mouse
//! input, every program that goes online is noted, and when input comes back
//! one line sums it up — a WARN naming what stands out (unsigned, a network
//! new to it or to this PC, a large upload), an INFO when everything was
//! usual, nothing at all when nothing went online. A film or a game pad also
//! means "no input", so the words say exactly that, never "you were away".
//!
//! Pure: the caller feeds idle time (`intent::idle_secs`) and connections.
//! Bounded: `MAX_PROGRAMS` programs, `MAX_NETS` network names each.

use std::collections::BTreeMap;

/// No keyboard / mouse input for this long starts a quiet period.
pub const AWAY_AFTER_SECS: f64 = 600.0;
/// Sent in total during the quiet period: worth naming.
pub const BIG_UPLOAD_BYTES: u64 = 50 * 1024 * 1024;
const MAX_PROGRAMS: usize = 64;
const MAX_NETS: usize = 3;

/// One program that went online during the quiet period.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Went {
    pub path:        String,
    pub conns:       u32,
    /// A network its own habits don't include (not for browsers).
    pub new_to_it:   bool,
    /// A network no program on this PC had used before.
    pub new_to_pc:   bool,
    /// Network labels, first seen first.
    pub nets:        Vec<String>,
}

/// The summary given when input comes back.
#[derive(Debug, Clone, PartialEq)]
pub struct Quiet {
    /// UNIX seconds: last input before, first input after.
    pub from:     f64,
    pub to:       f64,
    pub programs: BTreeMap<String, Went>,
    /// Programs not kept (over `MAX_PROGRAMS`).
    pub more:     u32,
}

#[derive(Debug, Default)]
pub struct AwayWatch {
    since:    Option<f64>,
    programs: BTreeMap<String, Went>,
    more:     u32,
}

impl AwayWatch {
    /// Is a quiet period running?
    pub fn is_quiet(&self) -> bool { self.since.is_some() }

    /// Call about once a second with the seconds since the last keyboard /
    /// mouse input. Returns the summary when input comes back after a quiet
    /// period in which something went online.
    pub fn tick(&mut self, now: f64, idle_secs: f64) -> Option<Quiet> {
        let last_input = now - idle_secs.max(0.0);
        if idle_secs >= AWAY_AFTER_SECS {
            if self.since.is_none() { self.since = Some(last_input); }
            return None;
        }
        let from = self.since.take()?;
        let programs = std::mem::take(&mut self.programs);
        let more = std::mem::replace(&mut self.more, 0);
        (!programs.is_empty()).then_some(Quiet { from, to: last_input, programs, more })
    }

    /// `program` (at `path`) opened a connection to `net` during the quiet period.
    pub fn note(&mut self, program: &str, path: &str, net: &str, new_to_it: bool, new_to_pc: bool) {
        if self.since.is_none() || program.trim().is_empty() { return; }
        let key = program.to_ascii_lowercase();
        if !self.programs.contains_key(&key) && self.programs.len() >= MAX_PROGRAMS {
            self.more = self.more.saturating_add(1);
            return;
        }
        let w = self.programs.entry(key).or_default();
        if w.path.is_empty() { w.path = path.to_string(); }
        w.conns = w.conns.saturating_add(1);
        w.new_to_it |= new_to_it;
        w.new_to_pc |= new_to_pc;
        if !net.is_empty() && w.nets.len() < MAX_NETS && !w.nets.iter().any(|n| n == net) {
            w.nets.push(net.to_string());
        }
    }
}

/// What makes one program worth naming (empty = usual). `unsigned`: its
/// signature verdict is known and it has none; `sent`: bytes it sent.
pub fn why_notable(w: &Went, unsigned: bool, sent: u64) -> Vec<String> {
    let mut why = Vec::new();
    if unsigned { why.push("unsigned".to_string()); }
    if w.new_to_pc { why.push("a network no program here had used".to_string()); }
    else if w.new_to_it { why.push("a network new to it".to_string()); }
    if sent >= BIG_UPLOAD_BYTES { why.push(format!("sent {} MB", sent / (1024 * 1024))); }
    why
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quiet_period_is_summed_up_once_input_comes_back() {
        let mut a = AwayWatch::default();
        let t = 10_000.0;
        assert_eq!(a.tick(t, 30.0), None);
        a.note("x.exe", r"C:\x.exe", "AS1", true, false);
        assert!(a.programs.is_empty(), "not quiet yet: nothing noted");
        // Ten minutes with no input: the period starts at the last input.
        assert_eq!(a.tick(t + 600.0, 600.0), None);
        assert!(a.is_quiet());
        a.note("Updater.exe", r"C:\u.exe", "AS8075 Microsoft (US)", false, false);
        a.note("updater.exe", r"C:\u.exe", "AS8075 Microsoft (US)", false, false);
        a.note("odd.exe", r"C:\Temp\odd.exe", "AS64512 Example (NL)", true, true);
        assert_eq!(a.tick(t + 1200.0, 1200.0), None, "still quiet");
        // Input again: one summary, then the watch is reset.
        let q = a.tick(t + 1300.0, 2.0).expect("something went online");
        assert_eq!((q.from, q.to), (t, t + 1298.0));
        assert_eq!(q.programs.len(), 2);
        assert_eq!(q.programs["updater.exe"].conns, 2);
        assert!(q.programs["odd.exe"].new_to_pc);
        assert!(!a.is_quiet());
        assert_eq!(a.tick(t + 1301.0, 1.0), None);
    }

    #[test]
    fn nothing_online_means_nothing_said() {
        let mut a = AwayWatch::default();
        a.tick(0.0, 900.0);
        assert!(a.is_quiet());
        assert_eq!(a.tick(1000.0, 0.0), None);
        assert!(!a.is_quiet());
    }

    #[test]
    fn bounded_and_judged_plainly() {
        let mut a = AwayWatch::default();
        a.tick(0.0, 900.0);
        for i in 0..(MAX_PROGRAMS + 5) { a.note(&format!("p{i}.exe"), "", "AS1", false, false); }
        for i in 0..10 { a.note("p0.exe", "", &format!("AS{i}"), false, false); }
        let q = a.tick(1000.0, 0.0).unwrap();
        assert_eq!(q.programs.len(), MAX_PROGRAMS);
        assert_eq!(q.more, 5);
        assert_eq!(q.programs["p0.exe"].nets.len(), MAX_NETS);
        let usual = Went::default();
        assert!(why_notable(&usual, false, 1024).is_empty());
        let odd = Went { new_to_it: true, new_to_pc: true, ..Default::default() };
        assert_eq!(why_notable(&odd, true, BIG_UPLOAD_BYTES), vec![
            "unsigned".to_string(), "a network no program here had used".into(), "sent 50 MB".into()]);
    }
}
