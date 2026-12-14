//! MITRE ATT&CK kill-chain correlation.
//!
//! Turns the stream of isolated `SecuritySignal`s (from `core/signal.rs`) into
//! ranked **incidents**: related detections from the same process within a
//! sliding time window collapse into one `Incident` carrying an ordered ATT&CK
//! technique chain and a severity score. So instead of three separate toasts —
//! "chrome.exe intel-hit", "chrome.exe beaconing", "chrome.exe new port" — the
//! operator sees ONE ranked incident whose chain is `T1071 → T1071 → T1571`.
//!
//! **Correlation keys** (within the window):
//! 1. the process name (v1 behaviour, unchanged), and
//! 2. the **process tree** (`ingest_with_lineage`): a signal joins an incident
//!    whose member processes include it, its parent/ancestor, its descendant,
//!    or a sibling under a shared (non-system) parent — so an Office →
//!    PowerShell → certutil chain reads as ONE incident even though it spans
//!    three process names. Tree matching compares **pid and name** together
//!    (PID reuse can't glue unrelated processes), stops at shared session
//!    roots (explorer.exe, services.exe, svchost.exe, …) which would otherwise
//!    join every app the user launched, and merges two incidents when a new
//!    signal bridges them.
//!
//! Repeated identical detections coalesce (a `count`) so a scan storm doesn't
//! bloat the chain, and both the chain length and the total incident count
//! are bounded.

use crate::core::signal::{SecuritySignal, SignalKind};

/// Signals from a process within this many seconds of an incident's last
/// activity fold into it; a later signal opens a fresh incident.
const DEFAULT_WINDOW_SECS: f64 = 300.0; // 5 minutes
/// Keep at most this many incidents (evict oldest-by-activity beyond it).
const MAX_INCIDENTS: usize = 100;
/// Cap steps retained per incident (oldest dropped).
const MAX_CHAIN: usize = 40;
/// Score bonus per *additional* distinct ATT&CK technique — a multi-stage chain
/// is materially worse than repeated hits of one technique.
const MULTI_TECHNIQUE_BONUS: u32 = 20;
/// Score bonus per additional process in the incident's tree (max 3 counted):
/// detections spreading parent → child is itself an execution-chain signal.
const CROSS_PROCESS_BONUS: u32 = 15;
/// Detections of one address this close together are one event (see
/// `Incident::is_multistage`).
const SAME_EVENT_SECS: f64 = 2.0;

/// Shared session / service roots. Ancestry is truncated at the first of
/// these: everything a user launches descends from explorer.exe, and most
/// services from services.exe / svchost.exe — joining through them would
/// merge unrelated activity into one incident.
const TREE_ROOTS: &[&str] = &[
    "explorer.exe", "services.exe", "svchost.exe", "wininit.exe", "winlogon.exe",
    "csrss.exe", "smss.exe", "system", "system idle", "userinit.exe", "sihost.exe",
    "taskhostw.exe", "runtimebroker.exe", "lsass.exe", "dllhost.exe", "wmiprvse.exe",
];

fn is_tree_root(name: &str) -> bool {
    TREE_ROOTS.contains(&name.to_lowercase().as_str())
}

/// One step in an incident's chain (a coalesced run of like detections).
#[derive(Debug, Clone)]
pub struct ChainStep {
    pub ts:        f64,
    pub kind:      SignalKind,
    pub technique: &'static str,
    pub severity:  u8,
    pub remote:    Option<String>,
    pub detail:    String,
    pub count:     u32, // coalesced repeats of the same (kind, remote)
}

/// A correlated set of detections attributed to one process (or process tree).
#[derive(Debug, Clone)]
pub struct Incident {
    pub id:         u64,
    pub process:    String, // lowercased process name (the correlation key)
    pub pids:       Vec<u32>,
    pub remotes:    Vec<String>,
    pub chain:      Vec<ChainStep>,
    pub first_seen: f64,
    pub last_seen:  f64,
    /// Processes that raised detections, as (pid, lowercased name), ordered
    /// ancestors-first where known.
    pub members:    Vec<(u32, String)>,
    /// Pre-root ancestors of the members (pid, lowercased name) — what lets a
    /// later parent / sibling signal find this incident.
    pub ancestors:  Vec<(u32, String)>,
}

impl Incident {
    /// Distinct ATT&CK techniques, in first-seen order.
    pub fn distinct_techniques(&self) -> Vec<&'static str> {
        let mut v: Vec<&'static str> = Vec::new();
        for s in &self.chain {
            if !v.contains(&s.technique) {
                v.push(s.technique);
            }
        }
        v
    }

    /// Severity score: sum of step severities + a bonus per *extra* distinct
    /// technique (rewards genuine multi-stage chains over repeated single hits)
    /// + a bonus per extra process in the tree.
    pub fn score(&self) -> u32 {
        let base: u32 = self.chain.iter().map(|s| s.severity as u32).sum();
        let distinct = self.distinct_techniques().len() as u32;
        let bonus = distinct.saturating_sub(1) * MULTI_TECHNIQUE_BONUS;
        let procs = (self.process_names().len() as u32).saturating_sub(1).min(3);
        (base + bonus + procs * CROSS_PROCESS_BONUS).min(9999)
    }

    /// Distinct process names involved, ancestors first where known.
    pub fn process_names(&self) -> Vec<String> {
        let mut v: Vec<String> = Vec::new();
        for (_, n) in &self.members {
            if !v.contains(n) { v.push(n.clone()); }
        }
        if v.is_empty() { v.push(self.process.clone()); }
        v
    }

    /// True when detections span more than one process (a tree incident).
    pub fn is_cross_process(&self) -> bool {
        self.process_names().len() >= 2
    }

    /// A coarse severity band for display.
    pub fn severity_label(&self) -> &'static str {
        match self.score() {
            s if s >= 200 => "CRITICAL",
            s if s >= 120 => "HIGH",
            s if s >= 60 => "MEDIUM",
            _ => "LOW",
        }
    }

    /// True once the chain spans two or more distinct ATT&CK techniques — a real
    /// multi-stage sequence rather than a single repeated detection.
    ///
    /// Two detections of the same address within `SAME_EVENT_SECS` are one
    /// event described twice, not two stages: a single connection on a new
    /// port to an unusual place raises BASELINE and ANOMALY together, and
    /// that used to count as a chain (and held the dashboard at ACT NOW).
    pub fn is_multistage(&self) -> bool {
        let mut stages: Vec<(&'static str, f64, Option<&str>)> = Vec::new();
        for s in &self.chain {
            let seen = stages.iter().any(|(t, ts, remote)| {
                *t == s.technique
                    || (remote.is_some() && *remote == s.remote.as_deref() && (s.ts - ts).abs() <= SAME_EVENT_SECS)
            });
            if !seen { stages.push((s.technique, s.ts, s.remote.as_deref())); }
        }
        stages.len() >= 2
    }
}

pub struct CorrelationEngine {
    incidents:   Vec<Incident>,
    window_secs: f64,
    next_id:     u64,
}

impl CorrelationEngine {
    pub fn new() -> Self {
        Self { incidents: Vec::new(), window_secs: DEFAULT_WINDOW_SECS, next_id: 1 }
    }

    /// Fold a signal into the matching open incident for its process, or open a
    /// new one. Signals arriving after an incident's window has lapsed start a
    /// fresh incident (the old one stays in the list as history).
    pub fn ingest(&mut self, sig: &SecuritySignal) {
        self.ingest_with_lineage(sig, &[]);
    }

    /// Like `ingest`, with the signalling process's ancestry (nearest first,
    /// as (pid, name)) so detections across a process tree correlate.
    pub fn ingest_with_lineage(&mut self, sig: &SecuritySignal, lineage: &[(u32, String)]) {
        let key = sig.process.to_lowercase();
        let me: Option<(u32, String)> = (sig.pid > 4 && !key.is_empty()).then(|| (sig.pid, key.clone()));
        // Ancestry up to (not including) the first shared session root.
        let anc: Vec<(u32, String)> = lineage.iter()
            .take_while(|(pid, name)| *pid > 4 && !is_tree_root(name))
            .map(|(pid, name)| (*pid, name.to_lowercase()))
            .collect();

        // Every in-window incident related by name or by tree.
        let related: Vec<usize> = self.incidents.iter().enumerate().filter(|(_, inc)| {
            if (sig.ts - inc.last_seen).abs() > self.window_secs { return false; }
            if inc.process == key { return true; }
            let has = |set: &Vec<(u32, String)>, x: &(u32, String)| set.contains(x);
            me.as_ref().map_or(false, |m| has(&inc.members, m) || has(&inc.ancestors, m))
                || anc.iter().any(|a| has(&inc.members, a) || has(&inc.ancestors, a))
        }).map(|(i, _)| i).collect();

        let target = match related.as_slice() {
            [] => None,
            [only] => Some(*only),
            many => {
                // A signal bridging several incidents merges them into the most
                // recently active one.
                let keep = *many.iter()
                    .max_by(|a, b| self.incidents[**a].last_seen
                        .partial_cmp(&self.incidents[**b].last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal))
                    .expect("non-empty");
                let mut absorbed: Vec<Incident> = Vec::new();
                for &i in many.iter().rev() {
                    if i != keep { absorbed.push(self.incidents.remove(i)); }
                }
                let keep = keep - many.iter().filter(|&&i| i < keep).count();
                for other in absorbed { merge_into(&mut self.incidents[keep], other); }
                Some(keep)
            }
        };

        let i = match target {
            Some(i) => i,
            None => {
                self.incidents.push(Incident {
                    id:         self.next_id,
                    process:    key.clone(),
                    pids:       Vec::new(),
                    remotes:    Vec::new(),
                    chain:      Vec::new(),
                    first_seen: sig.ts,
                    last_seen:  sig.ts,
                    members:    Vec::new(),
                    ancestors:  Vec::new(),
                });
                self.next_id = self.next_id.saturating_add(1);
                self.incidents.len() - 1
            }
        };
        let inc = &mut self.incidents[i];
        add_step(inc, sig);
        inc.last_seen = inc.last_seen.max(sig.ts);
        if sig.ts < inc.first_seen { inc.first_seen = sig.ts; }
        if let Some(m) = me {
            if !inc.members.contains(&m) {
                // An ancestor of existing members goes first (tree order).
                if inc.ancestors.contains(&m) { inc.members.insert(0, m); } else { inc.members.push(m); }
            }
        }
        for a in anc {
            if !inc.ancestors.contains(&a) && inc.ancestors.len() < 64 { inc.ancestors.push(a); }
        }
        if target.is_none() { self.evict_if_needed(); }
    }

    /// Incidents ranked most-severe first (score, then most-recent).
    pub fn ranked(&self) -> Vec<&Incident> {
        let mut v: Vec<&Incident> = self.incidents.iter().collect();
        v.sort_by(|a, b| {
            b.score().cmp(&a.score()).then(
                b.last_seen
                    .partial_cmp(&a.last_seen)
                    .unwrap_or(std::cmp::Ordering::Equal),
            )
        });
        v
    }

    pub fn len(&self) -> usize { self.incidents.len() }
    pub fn is_empty(&self) -> bool { self.incidents.is_empty() }

    /// Number of incidents that are genuine multi-stage chains (≥2 techniques).
    pub fn multistage_count(&self) -> usize {
        self.incidents.iter().filter(|i| i.is_multistage()).count()
    }

    pub fn clear(&mut self) {
        self.incidents.clear();
    }

    fn evict_if_needed(&mut self) {
        while self.incidents.len() > MAX_INCIDENTS {
            // Drop the least-recently-active incident.
            if let Some((min_i, _)) = self
                .incidents
                .iter()
                .enumerate()
                .min_by(|a, b| {
                    a.1.last_seen
                        .partial_cmp(&b.1.last_seen)
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
            {
                self.incidents.remove(min_i);
            } else {
                break;
            }
        }
    }
}

/// Fold `other` into `into` (a bridging signal linked them).
fn merge_into(into: &mut Incident, other: Incident) {
    for p in other.pids { if !into.pids.contains(&p) { into.pids.push(p); } }
    for r in other.remotes { if !into.remotes.contains(&r) { into.remotes.push(r); } }
    for a in other.ancestors { if !into.ancestors.contains(&a) { into.ancestors.push(a); } }
    for m in other.members {
        if !into.members.contains(&m) {
            if into.ancestors.contains(&m) { into.members.insert(0, m); } else { into.members.push(m); }
        }
    }
    into.chain.extend(other.chain);
    into.chain.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    while into.chain.len() > MAX_CHAIN { into.chain.remove(0); }
    into.first_seen = into.first_seen.min(other.first_seen);
    into.last_seen = into.last_seen.max(other.last_seen);
}

/// Append `sig` to an incident, coalescing a consecutive repeat of the same
/// (kind, remote) and bounding the chain length.
fn add_step(inc: &mut Incident, sig: &SecuritySignal) {
    if sig.pid != 0 && !inc.pids.contains(&sig.pid) {
        inc.pids.push(sig.pid);
    }
    if let Some(r) = &sig.remote {
        if !r.is_empty() && !inc.remotes.contains(r) {
            inc.remotes.push(r.clone());
        }
    }

    // Coalesce an immediate repeat of the same detection type + peer.
    if let Some(last) = inc.chain.last_mut() {
        if last.kind == sig.kind && last.remote.as_deref() == sig.remote.as_deref() {
            last.count = last.count.saturating_add(1);
            last.ts = sig.ts;
            return;
        }
    }

    inc.chain.push(ChainStep {
        ts:        sig.ts,
        kind:      sig.kind,
        technique: sig.kind.attack_technique(),
        severity:  sig.severity,
        remote:    sig.remote.clone(),
        detail:    sig.detail.clone(),
        count:     1,
    });
    if inc.chain.len() > MAX_CHAIN {
        inc.chain.remove(0);
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn sig(ts: f64, proc: &str, kind: SignalKind, sev: u8, remote: Option<&str>) -> SecuritySignal {
        SecuritySignal::new(ts, 100, proc, remote.map(|s| s.to_string()), kind, sev, "detail")
    }

    #[test]
    fn same_process_in_window_forms_one_incident() {
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "chrome.exe", SignalKind::IntelHit, 90, Some("1.2.3.4")));
        e.ingest(&sig(1060.0, "chrome.exe", SignalKind::Beaconing, 75, Some("1.2.3.4")));
        e.ingest(&sig(1120.0, "chrome.exe", SignalKind::BaselineDeviation, 50, Some("1.2.3.4")));
        assert_eq!(e.len(), 1, "three detections in-window = one incident");
        let inc = &e.ranked()[0];
        assert_eq!(inc.chain.len(), 3);
        assert!(inc.is_multistage(), "IntelHit(T1071)+Baseline(T1571) span 2 techniques");
    }

    #[test]
    fn one_connection_described_twice_is_not_a_chain() {
        // A new port that is also off-profile: BASELINE and ANOMALY for the
        // same address in the same instant. One event, not two stages.
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "app.exe", SignalKind::BaselineDeviation, 45, Some("5.6.7.8")));
        e.ingest(&sig(1000.4, "app.exe", SignalKind::BehaviorAnomaly, 75, Some("5.6.7.8")));
        assert_eq!(e.multistage_count(), 0, "the same address at the same moment is one event");
        // The same two detections a minute apart, or to different addresses, are stages.
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "app.exe", SignalKind::BaselineDeviation, 45, Some("5.6.7.8")));
        e.ingest(&sig(1060.0, "app.exe", SignalKind::BehaviorAnomaly, 75, Some("5.6.7.8")));
        assert_eq!(e.multistage_count(), 1);
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "app.exe", SignalKind::BaselineDeviation, 45, Some("5.6.7.8")));
        e.ingest(&sig(1000.4, "app.exe", SignalKind::BehaviorAnomaly, 75, Some("9.9.9.9")));
        assert_eq!(e.multistage_count(), 1);
    }

    #[test]
    fn signals_outside_window_split_into_separate_incidents() {
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "svc.exe", SignalKind::ScanDetected, 60, None));
        // 10 minutes later — past the 5-minute window.
        e.ingest(&sig(1000.0 + 600.0, "svc.exe", SignalKind::ScanDetected, 60, None));
        assert_eq!(e.len(), 2, "gap beyond the window opens a new incident");
    }

    #[test]
    fn different_processes_are_separate_incidents() {
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "a.exe", SignalKind::IntelHit, 90, None));
        e.ingest(&sig(1010.0, "b.exe", SignalKind::IntelHit, 90, None));
        assert_eq!(e.len(), 2);
    }

    #[test]
    fn multistage_chain_outscores_repeated_single_technique() {
        let mut multi = CorrelationEngine::new();
        multi.ingest(&sig(1000.0, "p.exe", SignalKind::SpawnChain, 85, None));       // T1059
        multi.ingest(&sig(1001.0, "p.exe", SignalKind::IntelHit, 85, Some("9.9.9.9"))); // T1071
        multi.ingest(&sig(1002.0, "p.exe", SignalKind::BaselineDeviation, 85, Some("8.8.8.8"))); // T1571

        let mut repeat = CorrelationEngine::new();
        // Same total base severity but all one technique, distinct remotes so no coalesce.
        repeat.ingest(&sig(1000.0, "q.exe", SignalKind::IntelHit, 85, Some("1.1.1.1")));
        repeat.ingest(&sig(1001.0, "q.exe", SignalKind::IntelHit, 85, Some("2.2.2.2")));
        repeat.ingest(&sig(1002.0, "q.exe", SignalKind::IntelHit, 85, Some("3.3.3.3")));

        let ms = multi.ranked()[0].score();
        let rp = repeat.ranked()[0].score();
        assert!(ms > rp, "multi-technique ({ms}) must outscore single-technique repeats ({rp})");
        assert_eq!(multi.ranked()[0].severity_label(), "CRITICAL");
    }

    #[test]
    fn repeated_same_detection_coalesces() {
        let mut e = CorrelationEngine::new();
        for i in 0..5 {
            e.ingest(&sig(1000.0 + i as f64, "scan.exe", SignalKind::ScanDetected, 60, Some("5.5.5.5")));
        }
        let inc = &e.ranked()[0];
        assert_eq!(inc.chain.len(), 1, "identical repeats coalesce into one step");
        assert_eq!(inc.chain[0].count, 5);
    }

    #[test]
    fn ranked_orders_by_score_desc() {
        let mut e = CorrelationEngine::new();
        e.ingest(&sig(1000.0, "low.exe", SignalKind::BaselineDeviation, 50, None));
        e.ingest(&sig(1000.0, "high.exe", SignalKind::SpawnChain, 85, None));
        e.ingest(&sig(1001.0, "high.exe", SignalKind::IntelHit, 90, Some("6.6.6.6")));
        let ranked = e.ranked();
        assert_eq!(ranked[0].process, "high.exe", "most-severe incident ranks first");
    }

    fn sigp(ts: f64, pid: u32, proc: &str, kind: SignalKind) -> SecuritySignal {
        SecuritySignal::new(ts, pid, proc, None, kind, 70, "detail")
    }
    fn lin(v: &[(u32, &str)]) -> Vec<(u32, String)> {
        v.iter().map(|(p, n)| (*p, n.to_string())).collect()
    }

    #[test]
    fn child_then_parent_join_one_tree_incident() {
        let mut e = CorrelationEngine::new();
        // powershell (20) spawned by winword (10), which explorer (5) launched.
        e.ingest_with_lineage(&sigp(1000.0, 20, "powershell.exe", SignalKind::SpawnChain),
            &lin(&[(10, "WINWORD.EXE"), (5, "explorer.exe")]));
        e.ingest_with_lineage(&sigp(1030.0, 10, "winword.exe", SignalKind::IntelHit),
            &lin(&[(5, "explorer.exe")]));
        assert_eq!(e.len(), 1, "parent + child detections are one incident");
        let inc = &e.ranked()[0];
        assert!(inc.is_cross_process());
        assert_eq!(inc.process_names(), vec!["winword.exe".to_string(), "powershell.exe".to_string()],
            "ancestor listed first");
    }

    #[test]
    fn parent_then_child_and_siblings_join() {
        let mut e = CorrelationEngine::new();
        e.ingest_with_lineage(&sigp(1000.0, 10, "winword.exe", SignalKind::IntelHit), &lin(&[(5, "explorer.exe")]));
        e.ingest_with_lineage(&sigp(1010.0, 20, "powershell.exe", SignalKind::SpawnChain),
            &lin(&[(10, "winword.exe"), (5, "explorer.exe")]));
        // Sibling under the same (non-root) parent.
        e.ingest_with_lineage(&sigp(1020.0, 21, "certutil.exe", SignalKind::BaselineDeviation),
            &lin(&[(10, "winword.exe"), (5, "explorer.exe")]));
        assert_eq!(e.len(), 1);
        assert_eq!(e.ranked()[0].process_names().len(), 3);
    }

    #[test]
    fn session_roots_and_pid_reuse_do_not_glue() {
        let mut e = CorrelationEngine::new();
        // Two unrelated apps whose only common ancestor is explorer.
        e.ingest_with_lineage(&sigp(1000.0, 30, "chrome.exe", SignalKind::IntelHit), &lin(&[(5, "explorer.exe")]));
        e.ingest_with_lineage(&sigp(1001.0, 31, "spotify.exe", SignalKind::IntelHit), &lin(&[(5, "explorer.exe")]));
        assert_eq!(e.len(), 2, "explorer.exe is a session root, not a correlation link");
        // PID 30 reused by a different program: not the same process.
        e.ingest_with_lineage(&sigp(1002.0, 40, "evil.exe", SignalKind::IntelHit), &lin(&[(30, "notchrome.exe")]));
        assert_eq!(e.len(), 3, "pid match needs the same name");
    }

    #[test]
    fn bridging_signal_merges_incidents() {
        let mut e = CorrelationEngine::new();
        e.ingest_with_lineage(&sigp(1000.0, 10, "a.exe", SignalKind::IntelHit), &[]);
        e.ingest_with_lineage(&sigp(1001.0, 11, "b.exe", SignalKind::IntelHit), &[]);
        assert_eq!(e.len(), 2);
        // c.exe (12) descends from b (11) which descends from a (10): bridges both.
        e.ingest_with_lineage(&sigp(1002.0, 12, "c.exe", SignalKind::SpawnChain),
            &lin(&[(11, "b.exe"), (10, "a.exe")]));
        assert_eq!(e.len(), 1, "bridge merged the two incidents");
        assert_eq!(e.ranked()[0].chain.len(), 3);
    }

    #[test]
    fn pids_and_remotes_are_deduped() {
        let mut e = CorrelationEngine::new();
        let mut s1 = sig(1000.0, "p.exe", SignalKind::IntelHit, 90, Some("1.2.3.4"));
        s1.pid = 42;
        let mut s2 = sig(1010.0, "p.exe", SignalKind::Beaconing, 75, Some("1.2.3.4"));
        s2.pid = 42;
        e.ingest(&s1);
        e.ingest(&s2);
        let inc = &e.ranked()[0];
        assert_eq!(inc.pids, vec![42], "same pid recorded once");
        assert_eq!(inc.remotes, vec!["1.2.3.4".to_string()], "same remote recorded once");
    }
}
