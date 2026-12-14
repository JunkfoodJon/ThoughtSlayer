//! Action Center — what needs you, and what you can do about it.
//!
//! The last step of see → understand → act. ThoughtSlayer's detectors and
//! automations run on their own; this is where a person takes the *manual*
//! actions beyond them. It turns live state into **cases** (flagged
//! connections, incidents, detection alerts, reduced-protection notices),
//! explains each in plain words (Field Guide), and offers the actions that fit
//! — each one:
//!
//! - **typed** (`Action`), with the risk stated before it runs (`Risk`);
//! - **confirmed** when it can't be undone, changes the machine's posture, or
//!   reaches the network (tenet 1: never lock the user out; the Leak test);
//! - **logged** to `data/action_history.json` with an **undo** wherever one
//!   exists (unblock after block, restore a mark, remove an allow…).
//!
//! Pure logic: building cases, choosing actions and the history store. The
//! app performs the effects through the same paths the rest of the UI uses.

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::correlation::Incident;
use crate::core::field_guide::{self, Act, Concern, IncidentStory, Place};
use crate::core::models::{Classification, ConnectionKey, ConnectionRecord};

const HISTORY_CAP: usize = 300;
const EVIDENCE_LINES: usize = 6;

// ── Inputs ─────────────────────────────────────────────────────────

/// One detection alert, as the Action Center needs it.
#[derive(Debug, Clone)]
pub struct AlertInput {
    /// Monotonic alert id (newer = larger).
    pub id:      u64,
    pub time:    String,
    pub message: String,
    pub guide:   &'static str,
    pub ip:      Option<String>,
    pub exe:     Option<String>,
}

/// Machine state that produces "reduced protection" cases.
#[derive(Debug, Clone, Copy)]
pub struct SystemState {
    pub elevated: bool,
    /// ETW name lookups are arriving (DNS-Client).
    pub etw:      bool,
    /// ETW bytes per connection are arriving (Kernel-Network; Administrator).
    pub etw_bytes: bool,
}

/// A frozen program (FREEZE, INTELLIGENCE_BATCH2 A1) — shown as a case so it
/// is never forgotten.
#[derive(Debug, Clone)]
pub struct FrozenInput {
    pub pid:       u32,
    pub name:      String,
    pub path:      String,
    /// "auto-thaw in 24 min" / "until you thaw it".
    pub remaining: String,
    pub since:     String,
    pub suspended: bool,
    pub jailed:    bool,
}

/// A known LAN device (for trusting one from a case).
#[derive(Debug, Clone)]
pub struct DeviceInput {
    pub ip:      String,
    pub mac:     String,
    pub trusted: bool,
}

// ── Cases ──────────────────────────────────────────────────────────

/// What a case is about — everything an action might need.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Subject {
    pub ip:      Option<String>,
    pub process: Option<String>,
    pub pids:    Vec<u32>,
    pub path:    Option<String>,
    /// Live connections an action like "cut the connection" would act on.
    pub keys:    Vec<ConnectionKey>,
    pub port:    Option<u16>,
    pub mac:     Option<String>,
    /// P5: the startup entry that put this program there (removable).
    pub startup: Option<crate::core::persistence::Entry>,
    /// A frozen program that is paused right now (false: it ended, and only
    /// its network jail is left to lift).
    pub paused:  bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CaseSource {
    System,
    /// A new program's first 10 minutes (P9) — information, not an alarm.
    Probation,
    Alert,
    Incident,
    Connection,
    /// A program you froze (listed first among equals: it's waiting on you).
    Frozen,
}

#[derive(Debug, Clone)]
pub struct Case {
    /// Stable within a session.
    pub id:       String,
    pub source:   CaseSource,
    /// Field Guide entry that explains it.
    pub guide:    &'static str,
    pub concern:  Concern,
    /// Plain one-line summary.
    pub title:    String,
    pub evidence: Vec<String>,
    pub subject:  Subject,
    /// Occurrences folded into this case.
    pub count:    u32,
    /// Freshness mark: a dismissed case comes back if this grows.
    pub fresh:    f64,
    pub story:    Option<IncidentStory>,
    /// The three questions a person asks, answered from the evidence (A5).
    pub triage:   Vec<Triage>,
}

/// How one triage answer reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Good,
    Unsure,
    Bad,
}

/// One answered question ("Where does it live?" → ✓ Program Files).
#[derive(Debug, Clone, PartialEq)]
pub struct Triage {
    pub question: &'static str,
    pub mark:     Mark,
    pub answer:   String,
}

/// Auto-triage (INTELLIGENCE_BATCH2 A5): where does the program live, is it
/// who it claims to be, has it done this before — each answered from what
/// ThoughtSlayer already knows about the connection.
pub fn triage_for(r: &ConnectionRecord) -> Vec<Triage> {
    use crate::core::evidence::Habit;
    use crate::core::identity::{classify_path, system_drive, PathClass};
    if r.pid <= 4 {
        return vec![Triage { question: "What is it?", mark: Mark::Good, answer: "Windows itself (System)".into() }];
    }
    let mut out = Vec::new();
    out.push(if r.process_path.is_empty() {
        Triage { question: "Where does it live?", mark: Mark::Unsure,
                 answer: "unknown \u{2014} its file isn't visible without Administrator".into() }
    } else {
        let c = classify_path(&r.process_path, &system_drive());
        let mark = if c.established() { Mark::Good }
                   else if c.staging() || c == PathClass::Network { Mark::Bad }
                   else { Mark::Unsure };
        Triage { question: "Where does it live?", mark, answer: format!("in {}", c.label()) }
    });
    let impostor = r.evidence.factors.iter().find(|f| f.text.starts_with("looks like an impostor"));
    out.push(if let Some(f) = impostor {
        Triage { question: "Is it who it claims to be?", mark: Mark::Bad, answer: f.text.clone() }
    } else if r.process_path.is_empty() {
        Triage { question: "Is it who it claims to be?", mark: Mark::Unsure, answer: "can't check without its file".into() }
    } else if r.sig_pending {
        Triage { question: "Is it who it claims to be?", mark: Mark::Unsure, answer: "signature still being checked".into() }
    } else if r.signed {
        let who = if r.signer.is_empty() { "a verified publisher".to_string() } else { r.signer.clone() };
        Triage { question: "Is it who it claims to be?", mark: Mark::Good, answer: format!("signed by {}", who) }
    } else {
        Triage { question: "Is it who it claims to be?", mark: Mark::Bad, answer: "not signed by any publisher".into() }
    });
    out.push(match r.habit {
        Habit::KnownNetwork => Triage { question: "Has it done this before?", mark: Mark::Good,
                                        answer: "yes \u{2014} this network is part of its usual habits".into() },
        Habit::NewNetwork => Triage { question: "Has it done this before?", mark: Mark::Bad,
                                      answer: "no \u{2014} it has never used this network before".into() },
        Habit::Untrained => Triage { question: "Has it done this before?", mark: Mark::Unsure,
                                     answer: "not known yet \u{2014} ThoughtSlayer is still learning its habits".into() },
    });
    out
}

/// Recommend ONE action for a case (A5), with the reason in plain words.
/// Returns an index into `acts` (from `actions_for`).
pub fn recommend(case: &Case, acts: &[Action]) -> Option<(usize, String)> {
    let find = |f: fn(&Action) -> bool| acts.iter().position(f);
    let bad = case.triage.iter().filter(|t| t.mark == Mark::Bad).count();
    let all_good = !case.triage.is_empty() && case.triage.iter().all(|t| t.mark == Mark::Good);
    match case.source {
        CaseSource::Frozen if !case.subject.paused => return find(|a| matches!(a, Action::Thaw { .. }))
            .map(|i| (i, "The program has ended; only its network jail is left. Lift it once you're sure the file is fine.".to_string())),
        CaseSource::Frozen => return find(|a| matches!(a, Action::Thaw { .. }))
            .map(|i| (i, "It's paused until you decide: thaw it if it turns out fine, end it if it doesn't.".to_string())),
        CaseSource::System => return find(|a| matches!(a, Action::RestartAsAdmin | Action::UpdateLists | Action::ArmDeception))
            .map(|i| (i, "This turns the missing protection on.".to_string())),
        // P9: something flagged it during probation → pause it; otherwise
        // reading the card is the job, and "keep watching" closes it.
        CaseSource::Probation if case.concern >= Concern::Medium => {
            if let Some(i) = find(|a| matches!(a, Action::Freeze { .. })) {
                return Some((i, "Something flagged it in its first minutes \u{2014} pause it while you read the card. THAW undoes it.".to_string()));
            }
        }
        CaseSource::Probation => return find(|a| matches!(a, Action::KeepWatching(_)))
            .map(|i| (i, "If the card is what you expected, close it \u{2014} the program stays watched like any other.".to_string())),
        _ => {}
    }
    if case.guide == "contested" {
        return if bad >= 2 {
            find(|a| matches!(a, Action::Unmark(_)))
                .map(|i| (i, "The program behind it doesn't check out either \u{2014} stop trusting the address.".to_string()))
        } else {
            find(|a| matches!(a, Action::KeepTrusting(_)))
                .map(|i| (i, "If you still know who this is, keep your mark; you'll be asked again when the lists change.".to_string()))
        };
    }
    if case.concern >= Concern::High || bad >= 2 {
        if let Some(i) = find(|a| matches!(a, Action::Freeze { .. })) {
            let why = if bad >= 2 {
                format!("{} of the questions above look wrong \u{2014} pause it and cut it off while you look. Nothing is lost, and THAW undoes it.", bad)
            } else {
                "It's serious \u{2014} pause it and cut it off while you check. Nothing is lost, and THAW undoes it.".to_string()
            };
            return Some((i, why));
        }
        if let Some(i) = find(|a| matches!(a, Action::BlockIp(_))) {
            return Some((i, "It's serious \u{2014} block the address so nothing on this computer can reach it (undo any time).".to_string()));
        }
        if let Some(i) = find(|a| matches!(a, Action::Kick(_))) {
            return Some((i, "It's serious \u{2014} cut the live connection now.".to_string()));
        }
    }
    if all_good {
        if let Some(i) = find(|a| matches!(a, Action::Dismiss { .. })) {
            return Some((i, "Everything checks out \u{2014} mark it reviewed. It comes back if anything new happens.".to_string()));
        }
    }
    if let Some(i) = find(|a| matches!(a, Action::Inspect { .. })) {
        return Some((i, "Take a closer look at where it's going before deciding.".to_string()));
    }
    find(|a| matches!(a, Action::Explain(_))).map(|i| (i, "Read what this means first.".to_string()))
}

fn live(r: &ConnectionRecord) -> bool {
    !matches!(r.state.as_str(), "CLOSED" | "TIME_WAIT")
}

fn is_detection(id: &str) -> bool {
    field_guide::get(id).map_or(false, |e| e.category == field_guide::Category::Detection)
}

/// Build every case from current state, most important first.
pub fn build_cases(
    records: &[ConnectionRecord],
    incidents: &[&Incident],
    alerts: &[AlertInput],
    devices: &[DeviceInput],
    frozen: &[FrozenInput],
    sys: SystemState,
) -> Vec<Case> {
    let mut cases: Vec<Case> = Vec::new();

    // 0. Programs you froze — held until you decide (or they auto-thaw).
    for f in frozen {
        // Not paused any more means the process is gone: it ended (or was
        // ended), or Windows gave its number to another program.
        let (title, concern) = if f.suspended {
            (format!("{} is frozen ({})", f.name, f.remaining), Concern::Medium)
        } else {
            (format!("{} has ended, but its network jail is still in place", f.name), Concern::Low)
        };
        let mut evidence = vec![format!("Frozen since {}", f.since)];
        evidence.push(if f.suspended { "Paused: it isn't running until you thaw it".to_string() }
                      else { "Not paused any more: the program it froze has ended".to_string() });
        evidence.push(if f.jailed { "Network jail: in place (all its traffic blocked, in and out)".to_string() }
                      else if f.path.is_empty() { "Network jail: not possible \u{2014} its file isn't known".to_string() }
                      else { "Network jail: not in place (needs Administrator)".to_string() });
        if !f.path.is_empty() { evidence.push(format!("File: {}", f.path)); }
        cases.push(Case {
            id: format!("frozen|{}", f.pid), source: CaseSource::Frozen, guide: "freeze", concern,
            title, evidence,
            subject: Subject {
                ip: None, process: Some(f.name.clone()), pids: vec![f.pid],
                path: (!f.path.is_empty()).then(|| f.path.clone()), keys: Vec::new(), port: None, mac: None, startup: None,
                paused: f.suspended,
            },
            count: 1, fresh: f.pid as f64, story: None, triage: Vec::new(),
        });
    }

    // An alert belongs to the (program, address) it names — one that names
    // another program on the same address is that program's, never merged in.
    let alert_fits = |a: &AlertInput, ip: &str, prog: &str|
        a.ip.as_deref() == Some(ip) && a.exe.as_ref().map_or(true, |x| x.eq_ignore_ascii_case(prog));
    // Latest detection alert about this program and address — the "why" for a FOE connection.
    let why_for = |ip: &str, prog: &str| alerts.iter()
        .filter(|a| (is_detection(a.guide) || a.guide == "foe") && alert_fits(a, ip, prog))
        .max_by_key(|a| a.id);

    // 1. Live FOE connections, one case per (program, address).
    let mut foe_groups: Vec<((String, String), Vec<&ConnectionRecord>)> = Vec::new();
    for r in records.iter().filter(|r| r.classification == Classification::Foe && live(r)
        && r.key.protocol != "UDP" && !r.key.remote_addr.is_empty())
    {
        let k = (r.process_name.to_ascii_lowercase(), r.key.remote_addr.clone());
        match foe_groups.iter_mut().find(|(g, _)| *g == k) {
            Some((_, v)) => v.push(r),
            None => foe_groups.push((k, vec![r])),
        }
    }
    let mut foe_pairs: Vec<(String, String)> = Vec::new(); // (address, program)
    for ((_, ip), recs) in &foe_groups {
        let r0 = recs[0];
        let why = why_for(ip, &r0.process_name);
        let guide = match why {
            Some(a) if is_detection(a.guide) => a.guide,
            _ if r0.intel_hit => "intel",
            _ if r0.policy_violation => "policy",
            _ if r0.honeypot_suspect => "honeypot",
            _ => "foe",
        };
        let concern = field_guide::get(guide).map_or(Concern::High, |e| e.concern.max(Concern::High));
        let name = if r0.process_name.is_empty() { "An unidentified program".to_string() } else { r0.process_name.clone() };
        let mut ports: Vec<u16> = recs.iter().map(|r| r.key.remote_port).collect();
        ports.sort_unstable();
        ports.dedup();
        let mut evidence = vec![
            format!("Program: {}{}", name, if r0.process_path.is_empty() { String::new() } else { format!(" \u{2014} {}", r0.process_path) }),
            if r0.sig_pending { "Signature: still being checked".to_string() }
            else if r0.signed { format!("Signed by: {}", if r0.signer.is_empty() { "a verified publisher" } else { r0.signer.as_str() }) }
            else { "Signature: NOT signed".to_string() },
            format!("Destination: {} port {} \u{2014} {}{}", ip,
                ports.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "),
                if r0.geo.asn.is_empty() { "unknown network".to_string() } else { r0.geo.asn.clone() },
                if r0.geo.country_code.is_empty() { String::new() } else { format!(", {}", r0.geo.country_code) }),
            format!("{} live connection{}", recs.len(), if recs.len() == 1 { "" } else { "s" }),
        ];
        if let Some(a) = why { evidence.push(format!("Why: {}", a.message)); }
        if !r0.spawn_chain.is_empty() {
            let mut chain: Vec<&str> = r0.spawn_chain.iter().rev().map(|s| s.as_str()).collect();
            chain.push(&name);
            evidence.push(format!("Started by: {}", chain.join(" \u{2192} ")));
        }
        let mut pids: Vec<u32> = recs.iter().map(|r| r.pid).filter(|&p| p > 4).collect();
        pids.sort_unstable();
        pids.dedup();
        cases.push(Case {
            id: format!("foe|{}|{}", name.to_ascii_lowercase(), ip),
            source: CaseSource::Connection,
            guide, concern,
            title: format!("{} is connected to a flagged address ({})", name, ip),
            evidence,
            subject: Subject {
                ip: Some(ip.clone()),
                process: (!r0.process_name.is_empty()).then(|| r0.process_name.clone()),
                pids,
                path: (!r0.process_path.is_empty()).then(|| r0.process_path.clone()),
                keys: recs.iter().map(|r| r.key.clone()).collect(),
                port: ports.first().copied(),
                mac: None,
                startup: None,
                paused: false,
            },
            count: recs.len() as u32,
            fresh: recs.iter().map(|r| r.first_seen).fold(0.0, f64::max),
            story: None,
            triage: triage_for(r0),
        });
        foe_pairs.push((ip.clone(), r0.process_name.clone()));
    }

    // 1b. Your FRIEND marks contradicted by a threat list (C7).
    let mut contested: Vec<(String, Vec<&ConnectionRecord>)> = Vec::new();
    for r in records.iter().filter(|r| r.classification == Classification::Friend
        && r.verdict_reason.starts_with(crate::core::tracker::CONTESTED_PREFIX))
    {
        match contested.iter_mut().find(|(ip, _)| *ip == r.key.remote_addr) {
            Some((_, v)) => v.push(r),
            None => contested.push((r.key.remote_addr.clone(), vec![r])),
        }
    }
    for (ip, recs) in &contested {
        let r0 = recs[0];
        let why = r0.verdict_reason.trim_start_matches(crate::core::tracker::CONTESTED_PREFIX).to_string();
        let mut pids: Vec<u32> = recs.iter().map(|r| r.pid).filter(|&p| p > 4).collect();
        pids.sort_unstable();
        pids.dedup();
        cases.push(Case {
            id: format!("contested|{}", ip), source: CaseSource::Connection, guide: "contested", concern: Concern::Low,
            title: format!("You trust {}, but it's on a threat list", ip),
            evidence: vec![why, format!("Program: {}", r0.process_name),
                           format!("{} connection{}", recs.len(), if recs.len() == 1 { "" } else { "s" })],
            subject: Subject {
                ip: Some(ip.clone()), process: (!r0.process_name.is_empty()).then(|| r0.process_name.clone()),
                pids, path: (!r0.process_path.is_empty()).then(|| r0.process_path.clone()),
                keys: recs.iter().filter(|r| live(r)).map(|r| r.key.clone()).collect(),
                port: Some(r0.key.remote_port), mac: None, startup: None, paused: false,
            },
            count: recs.len() as u32, fresh: recs.iter().map(|r| r.first_seen).fold(0.0, f64::max),
            story: None, triage: triage_for(r0),
        });
    }

    // 2. Incidents.
    let mut incident_procs: Vec<String> = Vec::new();
    for inc in incidents {
        let story = field_guide::describe_incident(inc);
        let names: Vec<String> = inc.process_names().into_iter().filter(|n| !n.trim().is_empty()).collect();
        incident_procs.extend(names.iter().map(|n| n.to_ascii_lowercase()));
        if !inc.process.is_empty() { incident_procs.push(inc.process.to_ascii_lowercase()); }
        let top = story.steps.iter().max_by_key(|(e, _)| e.concern).map(|(e, _)| e.id).unwrap_or("incident");
        // An address-only incident (a threat-list hit on an address you
        // marked FRIEND) has no program: it is named by its address.
        let who = if !names.is_empty() { names.join(" \u{2192} ") }
                  else if !inc.process.is_empty() { inc.process.clone() }
                  else { inc.remotes.first().cloned().unwrap_or_else(|| "an address".into()) };
        let proc_name = names.last().cloned().unwrap_or_else(|| inc.process.clone());
        let recs: Vec<&ConnectionRecord> = records.iter()
            .filter(|r| inc.pids.contains(&r.pid) && live(r)).collect();
        // The subject is ONE program of the tree (the last one): its own pids
        // and its own file — never a relative's, or Freeze would pause one
        // program and jail another's file.
        let mut subj_pids: Vec<u32> = inc.members.iter()
            .filter(|(_, n)| n.eq_ignore_ascii_case(&proc_name)).map(|(p, _)| *p).collect();
        if subj_pids.is_empty() && inc.members.is_empty() { subj_pids = inc.pids.clone(); }
        subj_pids.retain(|&p| p > 4);
        subj_pids.dedup();
        let own = |r: &&&ConnectionRecord| subj_pids.contains(&r.pid) && r.process_name.eq_ignore_ascii_case(&proc_name);
        let evidence: Vec<String> = inc.chain.iter().rev().take(EVIDENCE_LINES)
            .map(|s| if s.count > 1 { format!("{} (\u{00D7}{})", s.detail, s.count) } else { s.detail.clone() })
            .collect();
        cases.push(Case {
            id: format!("inc|{}", inc.id),
            source: CaseSource::Incident,
            guide: top,
            concern: story.overall,
            title: format!("{}: {} related detection{} ({})", who, inc.chain.len(),
                if inc.chain.len() == 1 { "" } else { "s" }, inc.severity_label()),
            evidence,
            subject: Subject {
                ip: inc.remotes.first().cloned(),
                path: recs.iter().filter(own).find(|r| !r.process_path.is_empty()).map(|r| r.process_path.clone()),
                process: (!proc_name.is_empty()).then(|| proc_name.clone()),
                pids: subj_pids.clone(),
                keys: recs.iter().filter(|r| inc.remotes.contains(&r.key.remote_addr)).map(|r| r.key.clone()).collect(),
                port: None,
                mac: None,
                startup: None,
                paused: false,
            },
            count: inc.chain.iter().map(|s| s.count.max(1)).sum(),
            fresh: inc.last_seen,
            story: Some(story),
            triage: recs.iter().filter(own).next().or(recs.first()).map(|r| triage_for(r)).unwrap_or_default(),
        });
    }

    // 3. Detection alerts not already covered, grouped by (kind, subject).
    let mut groups: Vec<(String, Vec<&AlertInput>)> = Vec::new();
    for a in alerts {
        if foe_pairs.iter().any(|(ip, p)| alert_fits(a, ip, p)) { continue; }
        if a.exe.as_ref().map_or(false, |x| incident_procs.contains(&x.to_ascii_lowercase())) { continue; }
        let subj = a.exe.clone().or_else(|| a.ip.clone()).unwrap_or_default();
        let key = format!("alert|{}|{}", a.guide, subj);
        match groups.iter_mut().find(|(k, _)| *k == key) {
            Some((_, v)) => v.push(a),
            None => groups.push((key, vec![a])),
        }
    }
    for (key, v) in groups {
        let latest = v.iter().max_by_key(|a| a.id).copied().unwrap_or(v[0]);
        let entry = field_guide::get(latest.guide);
        let concern = entry.map_or(Concern::Low, |e| e.concern);
        let subj_name = latest.exe.clone().or_else(|| latest.ip.clone());
        let proc_recs: Vec<&ConnectionRecord> = latest.exe.as_ref().map(|x| records.iter()
            .filter(|r| r.process_name.eq_ignore_ascii_case(x) && live(r)).collect()).unwrap_or_default();
        let mut pids: Vec<u32> = proc_recs.iter().map(|r| r.pid).filter(|&p| p > 4).collect();
        pids.sort_unstable();
        pids.dedup();
        let keys: Vec<ConnectionKey> = match &latest.ip {
            Some(ip) => records.iter().filter(|r| &r.key.remote_addr == ip && live(r)
                && latest.exe.as_ref().map_or(true, |x| r.process_name.eq_ignore_ascii_case(x)))
                .map(|r| r.key.clone()).collect(),
            None => Vec::new(),
        };
        let mac = latest.ip.as_ref().and_then(|ip| devices.iter().find(|d| &d.ip == ip && !d.trusted)).map(|d| d.mac.clone());
        let mut msgs: Vec<&&AlertInput> = v.iter().collect();
        msgs.sort_by(|a, b| b.id.cmp(&a.id));
        let mut evidence: Vec<String> = msgs.iter().take(EVIDENCE_LINES).map(|a| format!("{}  {}", a.time, a.message)).collect();
        if v.len() > EVIDENCE_LINES { evidence.push(format!("\u{2026} and {} earlier", v.len() - EVIDENCE_LINES)); }
        cases.push(Case {
            id: key,
            source: CaseSource::Alert,
            guide: latest.guide,
            concern,
            title: match (entry, &subj_name) {
                (Some(e), Some(s)) => format!("{}: {}", e.name, s),
                (Some(e), None) => e.name.to_string(),
                (None, _) => latest.message.chars().take(80).collect(),
            },
            evidence,
            subject: Subject {
                ip: latest.ip.clone(),
                process: latest.exe.clone(),
                pids,
                path: proc_recs.iter().find(|r| !r.process_path.is_empty()).map(|r| r.process_path.clone()),
                keys,
                port: None,
                mac,
                startup: None,
                paused: false,
            },
            count: v.len() as u32,
            fresh: latest.id as f64,
            story: None,
            triage: proc_recs.first().map(|r| triage_for(r)).unwrap_or_default(),
        });
    }

    // 4. Reduced protection.
    if !sys.elevated {
        cases.push(system_case("sys|elevated", "elevated", Concern::Low,
            "Protection is limited: ThoughtSlayer isn't running as Administrator",
            "Blocking, cutting connections and reading every program's name need Administrator."));
    }
    if !sys.etw {
        cases.push(system_case("sys|etw", "etw", Concern::Low,
            "Some detections are off: Windows event tracing isn't available",
            "DIRECT-IP, DGA, CANARY, EXFIL and DNS-EXFIL need it (Administrator, or the Performance Log Users group)."));
    } else if !sys.etw_bytes {
        cases.push(system_case("sys|etw", "etw", Concern::Low,
            "Some detections are off: Windows shares bytes per connection only with Administrator",
            "Name lookups are watched. EXFIL, upload sizes, heartbeats and who-spoke-first need bytes per connection."));
    }

    sort_cases(&mut cases);
    cases
}

/// Most serious first; then by source, then newest.
pub fn sort_cases(cases: &mut [Case]) {
    cases.sort_by(|a, b| b.concern.cmp(&a.concern)
        .then(b.source.cmp(&a.source))
        .then(b.fresh.partial_cmp(&a.fresh).unwrap_or(std::cmp::Ordering::Equal)));
}

/// U2: one moment on a case's timeline strip.
#[derive(Debug, Clone, PartialEq)]
pub enum TimelineKind {
    /// An alert; level 0 info … 3 critical.
    Alert(u8),
    /// Something you did.
    Action,
    Frozen,
    Thawed,
}

#[derive(Debug, Clone, PartialEq)]
pub struct TimelineEvent {
    pub ts:   f64,
    pub kind: TimelineKind,
    pub text: String,
}

/// U2: the case's history, from alerts (ts, level, message) and your
/// actions (ts, what) that name its program or address. Oldest first, ≤ 200.
pub fn case_timeline(subject: &Subject, alerts: &[(f64, u8, String)], history: &[(f64, String)]) -> Vec<TimelineEvent> {
    let mut terms: Vec<String> = Vec::new();
    if let Some(p) = subject.process.as_ref().filter(|p| !p.trim().is_empty()) { terms.push(p.to_ascii_lowercase()); }
    if let Some(ip) = subject.ip.as_ref().filter(|i| !i.is_empty()) { terms.push(ip.to_ascii_lowercase()); }
    if terms.is_empty() { return Vec::new(); }
    let names = |t: &str| { let l = t.to_ascii_lowercase(); terms.iter().any(|x| l.contains(x.as_str())) };
    let mut out: Vec<TimelineEvent> = alerts.iter().filter(|(_, _, m)| names(m))
        .map(|(ts, lvl, m)| TimelineEvent { ts: *ts, kind: TimelineKind::Alert(*lvl), text: m.clone() }).collect();
    for (ts, what) in history.iter().filter(|(_, w)| names(w)) {
        let w = what.to_ascii_lowercase();
        let kind = if w.starts_with("freeze") { TimelineKind::Frozen }
                   else if w.starts_with("thaw") || w.starts_with("undo: thaw") { TimelineKind::Thawed }
                   else { TimelineKind::Action };
        out.push(TimelineEvent { ts: *ts, kind, text: what.clone() });
    }
    out.sort_by(|a, b| a.ts.partial_cmp(&b.ts).unwrap_or(std::cmp::Ordering::Equal));
    if out.len() > 200 { out.drain(0..out.len() - 200); }
    out
}

/// P9: a probation card as a case (`pids` = the program's live processes).
pub fn probation_case(card: &crate::core::probation::Card, pids: Vec<u32>) -> Case {
    Case {
        id: format!("probation|{}", card.id),
        source: CaseSource::Probation,
        guide: "probation",
        concern: if card.flagged { Concern::Medium } else { Concern::Low },
        title: format!("New program {} \u{2014} its first 10 minutes", card.name),
        evidence: card.lines.clone(),
        subject: Subject {
            process: Some(card.name.clone()), pids, path: Some(card.path.clone()), ..Default::default()
        },
        count: 1,
        fresh: card.ended,
        story: None,
        triage: Vec::new(),
    }
}

fn system_case(id: &str, guide: &'static str, concern: Concern, title: &str, why: &str) -> Case {
    Case {
        id: id.to_string(), source: CaseSource::System, guide, concern,
        title: title.to_string(), evidence: vec![why.to_string()],
        subject: Subject::default(), count: 1, fresh: 0.0, story: None, triage: Vec::new(),
    }
}

// ── Actions ────────────────────────────────────────────────────────

/// Something the user can do from the Action Center.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Inspect { ip: String, process: String },
    Explain(&'static str),
    GoTo(Place),
    MarkFriend(String),
    MarkFoe(String),
    BlockIp(String),
    UnblockIp(String),
    Kick(Vec<ConnectionKey>),
    AllowForApp { process: String, ip: String, port: u16 },
    EndProcess { pid: u32, name: String },
    /// Suspend + network-jail a program; `minutes` = auto-thaw (0 = never).
    Freeze { pid: u32, name: String, path: String, minutes: u32 },
    /// Resume a frozen program and lift its jail.
    Thaw { pid: u32, name: String },
    /// CONTESTED: keep your FRIEND mark despite the current threat lists.
    KeepTrusting(String),
    /// Take your manual mark off an address (back to UNKNOWN).
    Unmark(String),
    /// A6: stop raising `tag` alerts for this program + publisher (90 days).
    AddTuneRule { tag: String, process: String, publisher: String },
    /// A6: remove a tuning rule.
    RemoveTuneRule { id: u64, tag: String, process: String, publisher: String },
    ShowFile(String),
    CopyText(String),
    TrustDevice { mac: String },
    ArmDeception,
    UpdateLists,
    /// Fetch DB-IP's free City + ASN databases (opt-in; checked before use).
    UpdateGeoIp,
    /// Hostname (reverse-DNS) lookups on or off (`core::dns`).
    SetHostnameLookups(bool),
    /// Start ThoughtSlayer when you sign in (core::autostart).
    SetAutostart(bool),
    /// Start ThoughtSlayer again as Administrator (Windows prompt).
    RestartAsAdmin,
    ExportGuide,
    /// A4: write an offline case file (HTML + JSON) about this program.
    CaseFile { process: String, headline: String },
    /// P5: take a startup entry out (Run value deleted / Startup file quarantined).
    RemoveStartup(crate::core::persistence::Entry),
    /// P9: a Zero-Trust MONITOR policy learned from where the program went.
    ZtLearn(String),
    /// P9: "keep watching" — the probation card is reviewed.
    KeepWatching(u64),
    /// U4: keep a frozen program paused longer before it thaws itself.
    ExtendFreeze { pid: u32, name: String, minutes: u32 },
    /// EXPOSURE: close a door to other computers (inbound firewall block).
    CloseDoor { target: crate::core::door_fix::Target, scope: crate::core::door_fix::Scope },
    /// EXPOSURE: take ThoughtSlayer's block for a door away again.
    OpenDoor { target: crate::core::door_fix::Target, scope: crate::core::door_fix::Scope },
    /// EXPOSURE: switch the door's Windows feature off (the service, or
    /// Remote Desktop's own switch); the exact prior setting is kept for undo.
    TurnOffFeature { target: crate::core::door_fix::Target, feature: crate::core::feature_switch::Feature },
    Dismiss { case: String, fresh: f64 },
    /// "Remind me in 1 h": put the case away until `until` (UNIX seconds).
    Snooze { case: String, until: f64 },
    /// Trust a program while its file and signer stay as they are now.
    TrustProgram(String),
    /// Take that trust away.
    UntrustProgram(String),
    /// Block every connection of one program, in and out (its file).
    BlockProgram { name: String, path: String },
    /// Lift that block.
    UnblockProgram { name: String, path: String },
}

/// How careful to be before running an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Risk {
    /// Looks, navigates or copies — changes nothing.
    Safe,
    /// Changes something, and the history can undo it.
    Undoable,
    /// Can't be undone, changes the machine's exposure, or uses the network:
    /// asks first.
    Confirm,
}

fn is_local(ip: &str) -> bool { crate::utils::net::is_local_ip(ip) }

impl Action {
    pub fn label(&self) -> String {
        match self {
            Action::Inspect { .. }        => "Inspect".into(),
            Action::Explain(id)           => format!("Explain {}", field_guide::get(id).map_or("", |e| e.term)),
            Action::GoTo(p)               => format!("Open {}", p.label()),
            Action::MarkFriend(ip)        => format!("It's fine \u{2014} mark {} FRIEND", ip),
            Action::MarkFoe(ip)           => format!("Mark {} FOE", ip),
            Action::BlockIp(ip)           => format!("Block {}", ip),
            Action::UnblockIp(ip)         => format!("Unblock {}", ip),
            Action::Kick(k)               => format!("Cut {} connection{}", k.len(), if k.len() == 1 { "" } else { "s" }),
            Action::AllowForApp { process, ip, .. } => format!("Allow {} for {}", ip, process),
            Action::EndProcess { pid, name } => format!("End {} (pid {})", name, pid),
            Action::Freeze { name, minutes, .. } => match minutes {
                0 => format!("Freeze {} until you thaw it", name),
                m if *m >= 60 => format!("Freeze {} ({} h)", name, m / 60),
                m => format!("Freeze {} ({} min)", name, m),
            },
            Action::Thaw { name, .. }     => format!("Thaw {}", name),
            Action::KeepTrusting(ip)      => format!("I know {} \u{2014} keep trusting it", ip),
            Action::Unmark(ip)            => format!("Remove my mark on {}", ip),
            Action::AddTuneRule { tag, process, .. } => format!("Stop raising {} for {}", tag, process),
            Action::RemoveTuneRule { tag, process, .. } => format!("Raise {} for {} again", tag, process),
            Action::ShowFile(_)           => "Show the file in Explorer".into(),
            Action::CopyText(_)           => "Copy the file path".into(),
            Action::TrustDevice { .. }    => "Mark this device trusted".into(),
            Action::ArmDeception          => "Arm DECEPTION".into(),
            Action::UpdateLists           => "Update the threat lists".into(),
            Action::UpdateGeoIp           => "Update the GeoIP database".into(),
            Action::SetHostnameLookups(on) => format!("Turn hostname lookups {}", if *on { "on" } else { "off" }),
            Action::SetAutostart(on)      => format!("Turn Start with Windows {}", if *on { "on" } else { "off" }),
            Action::RestartAsAdmin        => "Restart as Administrator".into(),
            Action::ExportGuide           => "Export the printable Field Guide".into(),
            Action::CaseFile { process, .. } => format!("Save a case file about {}", process),
            Action::RemoveStartup(e)      => format!("Remove \"{}\" from startup", e.name),
            Action::ZtLearn(p)            => format!("Zero-Trust from this: learn where {} goes", p),
            Action::KeepWatching(_)       => "Keep watching".into(),
            Action::ExtendFreeze { name, minutes, .. } => format!("Keep {} frozen {} min longer", name, minutes),
            Action::CloseDoor { target, scope } => format!("Close {} {}", target.name, scope.label()),
            Action::OpenDoor { target, scope }  => format!("Reopen {} {}", target.name, scope.label()),
            Action::TurnOffFeature { feature, .. } => format!("Turn off {}", feature.label),
            Action::Dismiss { .. }        => "Reviewed \u{2014} dismiss".into(),
            Action::Snooze { .. }         => "Remind me in 1 h".into(),
            Action::TrustProgram(n)       => format!("Trust {}", n),
            Action::UntrustProgram(n)     => format!("Stop trusting {}", n),
            Action::BlockProgram { name, .. } => format!("Block every connection from {}", name),
            Action::UnblockProgram { name, .. } => format!("Unblock {}", name),
        }
    }

    /// What will happen, in plain words.
    pub fn detail(&self) -> String {
        match self {
            Action::Inspect { .. }   => "Opens the details window for this address and program.".into(),
            Action::Explain(_)       => "Opens this in the Field Guide.".into(),
            Action::GoTo(_)          => "Takes you there.".into(),
            Action::MarkFriend(_)    => "Trusts this address from now on; your mark overrides ThoughtSlayer. Undo in HISTORY.".into(),
            Action::MarkFoe(_)       => "Flags this address as dangerous from now on. Undo in HISTORY.".into(),
            Action::BlockIp(ip) if is_local(ip) =>
                "Blocks an address on YOUR OWN network \u{2014} blocking your router or a shared device can cut you off. Undo in HISTORY or ALERTS \u{2192} FIREWALL.".into(),
            Action::BlockIp(_)       => "Nothing on this PC can reach it, until you lift the block. Needs Administrator. Undo in HISTORY or ALERTS \u{2192} FIREWALL.".into(),
            Action::UnblockIp(_)     => "Removes ThoughtSlayer's blocks for this address. Undo in HISTORY.".into(),
            Action::Kick(_)          => "Cuts the live connection now. The program can reconnect unless you also block the address. Needs Administrator.".into(),
            Action::AllowForApp { .. } => "Adds this address to the program's Zero-Trust allow-list. Undo in HISTORY.".into(),
            Action::EndProcess { .. } =>
                "Stops the program immediately. Unsaved work in it is lost, and this cannot be undone. Windows' own critical programs are never ended.".into(),
            Action::Freeze { .. } =>
                "Pauses the program and cuts it off from the network \u{2014} nothing is lost, and THAW undoes both. It thaws by itself after the time you choose. Windows' own critical programs are never frozen. The network jail needs Administrator.".into(),
            Action::Thaw { .. } => "Lets the program run again and lifts its network jail.".into(),
            Action::KeepTrusting(_) => "Keeps your FRIEND mark and stops asking \u{2014} until the threat lists change.".into(),
            Action::Unmark(_) => "Takes your mark off: the address is judged like any other again. Undo in HISTORY.".into(),
            Action::AddTuneRule { publisher, .. } => format!(
                "Silences this alert for this program{} for 90 days. The detection still feeds incidents, so a real attack still surfaces. Listed in TOOLS \u{2192} TUNING; undo in HISTORY.",
                if publisher.is_empty() { " (unsigned copies only)".to_string() } else { format!(" signed by {}", publisher) }),
            Action::RemoveTuneRule { .. } => "Deletes the rule: this alert is raised again. Undo in HISTORY.".into(),
            Action::ShowFile(_)      => "Opens File Explorer with the program's file selected, so you can see where it lives.".into(),
            Action::CopyText(_)      => "Copies the file's path \u{2014} paste it into your antivirus to scan just this file.".into(),
            Action::TrustDevice { .. } => "Stops alerting about this device. Undo in HISTORY.".into(),
            Action::ArmDeception     => "Opens decoy ports and watches canary names. This changes how your machine looks on the network. Undo in HISTORY.".into(),
            Action::UpdateLists      => "Downloads the latest public blocklists from the internet \u{2014} a plain download; nothing about you is sent.".into(),
            Action::UpdateGeoIp      => format!(
                "Downloads DB-IP's free City and ASN databases (about {} MB, licence CC BY 4.0) from download.db-ip.com, checks them, and uses them if they're newer. DB-IP sees a download request, nothing else \u{2014} every lookup still happens on this PC.",
                crate::core::geo_update::APPROX_MB),
            Action::SetHostnameLookups(false) =>
                "Stops asking your DNS server for the names of the addresses you're connected to, at once. A lookup already on its way can still finish. Names programs looked up themselves still show (they're read on this PC). Undo in HISTORY.".into(),
            Action::SetHostnameLookups(true) =>
                "Asks your usual DNS server for the name of each public address you're connected to, once per address. The query can reach the name server of whoever owns the address, so an attacker who controls it may see that someone looked. Undo in HISTORY.".into(),
            Action::SetAutostart(true) =>
                "Creates a Windows scheduled task that starts ThoughtSlayer with Administrator rights each time you sign in, without asking again. Turn it off here or undo in HISTORY.".into(),
            Action::SetAutostart(false) =>
                "Deletes the scheduled task. ThoughtSlayer then starts only when you start it. Undo in HISTORY.".into(),
            Action::RestartAsAdmin   => "Asks Windows for Administrator (the usual prompt), starts ThoughtSlayer again with full protection and closes this copy after saving. Nothing changes if you decline.".into(),
            Action::ExportGuide      => "Saves data\\field_guide.html for reading offline or printing.".into(),
            Action::CaseFile { .. }  => "Writes everything known about this program \u{2014} its file, signature, connections and why, alerts, incidents and what was done \u{2014} to data\\cases as a printable page (and a .json). It stays on this computer.".into(),
            Action::RemoveStartup(e) => format!(
                "Takes it out of {} so it no longer starts with Windows ({}). The program itself stays \u{2014} freeze or end it separately. Undo in HISTORY puts the entry back exactly.{}",
                e.loc.label(),
                if e.loc.reg_path().is_some() { "the registry value is deleted, only if it still says the same thing" } else { "the shortcut is moved to ThoughtSlayer's quarantine folder" },
                if e.loc.machine_wide() { " Needs Administrator." } else { "" }),
            Action::ZtLearn(p) => format!(
                "Creates a Zero-Trust policy for {} (MONITOR) from the places it went, so anything new it reaches later is flagged. Enforce it later in POLICY. Undo in HISTORY.", p),
            Action::KeepWatching(_) => "Takes this card off the list. The program is watched like any other: every detector still alerts on it. Undo in HISTORY.".into(),
            Action::ExtendFreeze { minutes, .. } => format!("Moves the automatic thaw {} minutes later. Undo in HISTORY.", minutes),
            Action::CloseDoor { target, scope } => format!(
                "Adds a Windows Firewall rule that blocks other computers from reaching {} ({}) {}. Inbound only \u{2014} nothing on this PC is turned off, and it wins over any rule that allows it. Needs Administrator. Undo in HISTORY or ALERTS \u{2192} FIREWALL.",
                target.name, target.ports_text(), scope.label()),
            Action::OpenDoor { target, scope } => format!(
                "Removes ThoughtSlayer's block for {} {}. Other computers can reach it again if Windows Firewall allows them. Needs Administrator. Undo in HISTORY.",
                target.name, scope.label()),
            Action::TurnOffFeature { feature, .. } => format!(
                "{} \u{2014} the door is gone, not just blocked. The exact previous setting is kept; undo in HISTORY or EXPOSURE puts it back. Needs Administrator.",
                if feature.switches.iter().all(|s| matches!(s, crate::core::feature_switch::Switch::RemoteDesktop)) {
                    "Flips Windows' own Remote Desktop switch off, as Settings does".to_string()
                } else {
                    format!("Stops {} and sets it to Disabled", feature.label)
                }),
            Action::Dismiss { .. }   => "Takes this off the list until something new happens. Undo in HISTORY.".into(),
            Action::Snooze { .. }    => "Takes this off the list for an hour; it comes back then, even if nothing changed. Undo in HISTORY.".into(),
            Action::TrustProgram(n)  => format!(
                "{}'s connections read FRIEND while its file stays where it is and is signed by the same signer. A moved, swapped or re-signed file loses the trust. Every detector still watches it. Undo in HISTORY.", n),
            Action::UntrustProgram(_) => "Its connections are judged by their evidence again. Undo in HISTORY.".into(),
            Action::BlockProgram { name, .. } => format!(
                "Blocks {}'s file in and out, so it can't reach anything and nothing can reach it. The program keeps running. Needs Administrator. Undo in HISTORY or ALERTS \u{2192} FIREWALL.", name),
            Action::UnblockProgram { name, .. } => format!("Removes ThoughtSlayer's block on {}. Undo in HISTORY.", name),
        }
    }

    pub fn risk(&self) -> Risk {
        match self {
            Action::Inspect { .. } | Action::Explain(_) | Action::GoTo(_)
            | Action::ShowFile(_) | Action::CopyText(_) | Action::ExportGuide | Action::CaseFile { .. } => Risk::Safe,
            Action::BlockIp(ip) if is_local(ip) => Risk::Confirm,
            Action::MarkFriend(_) | Action::MarkFoe(_) | Action::BlockIp(_) | Action::UnblockIp(_)
            | Action::AllowForApp { .. } | Action::TrustDevice { .. } | Action::Dismiss { .. } | Action::Snooze { .. }
            | Action::Thaw { .. } | Action::Unmark(_)
            | Action::AddTuneRule { .. } | Action::RemoveTuneRule { .. }
            | Action::ZtLearn(_) | Action::KeepWatching(_) | Action::ExtendFreeze { .. }
            | Action::OpenDoor { .. } | Action::SetHostnameLookups(false) | Action::SetAutostart(false)
            | Action::TrustProgram(_) | Action::UntrustProgram(_) | Action::UnblockProgram { .. } => Risk::Undoable,
            // Cuts a whole program off (it may be one Windows needs): ask.
            Action::BlockProgram { .. } => Risk::Confirm,
            // Turning lookups on starts network use: ask, like the downloads.
            Action::SetHostnameLookups(true) => Risk::Confirm,
            Action::SetAutostart(true) => Risk::Confirm,
            // Changes what other computers can reach (and can stop sharing): ask.
            Action::CloseDoor { .. } | Action::TurnOffFeature { .. } => Risk::Confirm,
            // Silences a threat-list conflict: logged, with its undo.
            Action::KeepTrusting(_) => Risk::Undoable,
            // Freeze is reversible, but it stops a program: ask (and choose the auto-thaw).
            Action::Kick(_) | Action::EndProcess { .. } | Action::ArmDeception | Action::UpdateLists | Action::UpdateGeoIp
            | Action::Freeze { minutes: 0, .. } | Action::RestartAsAdmin | Action::RemoveStartup(_) => Risk::Confirm,
            // A freeze with an automatic thaw stops nothing for good: undoable.
            Action::Freeze { .. } => Risk::Undoable,
        }
    }

    /// Only actions that change something are written to the history.
    pub fn is_logged(&self) -> bool { self.risk() != Risk::Safe }
}

// ── Blast radius (A3) ──────────────────────────────────────────────

/// What an action would touch, gathered by the app from local data only.
#[derive(Debug, Clone, Default)]
pub struct ImpactInput {
    /// Names seen resolving to the address.
    pub ip_hosts:            Vec<String>,
    /// Other programs connected to the address right now.
    pub ip_programs_now:     Vec<String>,
    /// Distinct programs that used the address in the connection log.
    pub ip_programs_history: usize,
    /// The address's network owner ("AS13335 Cloudflare, Inc.").
    pub ip_org:              String,
    /// Titles of the program's open windows.
    pub windows:             Vec<String>,
    /// Programs holding the door's ports open (CloseDoor).
    pub door_programs:       Vec<String>,
}

/// Networks that host many unrelated sites on shared addresses.
fn shared_network(org: &str) -> bool {
    const SHARED: &[&str] = &["cloudflare", "akamai", "fastly", "amazon", "google", "microsoft", "edgecast",
                              "cloudfront", "incapsula", "stackpath", "bunny", "limelight", "oracle", "alibaba"];
    let o = org.to_ascii_lowercase();
    SHARED.iter().any(|s| o.contains(s))
}

fn short_list(v: &[String], n: usize) -> String {
    let mut s: Vec<&str> = v.iter().take(n).map(String::as_str).collect();
    if v.len() > n { s.push("\u{2026}"); }
    s.join(", ")
}

/// Plain lines saying what an action would touch — shown before it runs so
/// "asks first" is an informed choice, not a scary one (A3).
pub fn impact_lines(a: &Action, i: &ImpactInput) -> Vec<String> {
    let mut out = Vec::new();
    match a {
        Action::BlockIp(_) => {
            if !i.ip_hosts.is_empty() {
                out.push(format!("This address serves {} \u{2014} blocking it blocks {} for every program.",
                    short_list(&i.ip_hosts, 3), if i.ip_hosts.len() == 1 { "that site" } else { "those sites" }));
            }
            if !i.ip_programs_now.is_empty() {
                out.push(format!("Also in use right now by {}.", short_list(&i.ip_programs_now, 4)));
            }
            if i.ip_programs_history > 1 {
                out.push(format!("{} programs have used it in the connection log.", i.ip_programs_history));
            }
            if shared_network(&i.ip_org) {
                out.push(format!("It belongs to {}, a shared network \u{2014} one address can host many unrelated sites.", i.ip_org));
            }
        }
        Action::Kick(_) => {
            if !i.ip_programs_now.is_empty() {
                out.push(format!("Other programs on the same address stay connected: {}.", short_list(&i.ip_programs_now, 4)));
            }
            out.push("It can reconnect unless you also block the address.".into());
        }
        Action::EndProcess { .. } => {
            out.push(if i.windows.is_empty() { "It has no open windows.".to_string() }
                else { format!("It has {} open window{} ({}) \u{2014} unsaved work in them is lost.",
                    i.windows.len(), if i.windows.len() == 1 { "" } else { "s" }, short_list(&i.windows, 2)) });
        }
        Action::RemoveStartup(e) => {
            out.push("The program stays installed and can still be started by hand \u{2014} it just won't start with Windows.".into());
            if let Some(f) = &e.file { out.push(format!("The shortcut {} goes to the quarantine folder.", f)); }
        }
        Action::CloseDoor { target, .. } => {
            match target.family() {
                Some(f) => { out.push(f.stops.into()); out.push(f.stays.into()); }
                None => {
                    out.push(format!("Other computers can't reach {} on this PC.", target.ports_text()));
                    out.push("This PC can still reach the same port on other computers.".into());
                }
            }
            if !i.door_programs.is_empty() {
                out.push(format!("Held open by {} \u{2014} it keeps running; only other computers are kept out.",
                    short_list(&i.door_programs, 3)));
            }
        }
        Action::TurnOffFeature { target, feature } => {
            if let Some(f) = target.family() { out.push(f.stops.into()); }
            out.push(format!("Switched off on this PC, not just blocked: {} stops now and won't start with Windows.", feature.label));
            if let Some(f) = target.family() { out.push(f.stays.into()); }
            out.push("The exact previous setting is kept \u{2014} undo puts it back as it was.".into());
        }
        Action::Freeze { .. } => {
            if !i.windows.is_empty() {
                out.push(format!("Its {} window{} ({}) will stop responding until you thaw it \u{2014} nothing in them is lost.",
                    i.windows.len(), if i.windows.len() == 1 { "" } else { "s" }, short_list(&i.windows, 2)));
            }
        }
        _ => {}
    }
    out
}

/// Addresses that must never be blocked: the machine itself, and "any".
fn never_block(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(a) => a.is_loopback() || a.is_unspecified(),
        Err(_) => true,
    }
}

/// Windows programs that must never be ended from the Action Center (or by
/// SOAR) — ending them can crash or destabilise Windows. An empty name is
/// treated as protected (fail safe).
pub fn is_protected_process(name: &str) -> bool {
    const PROTECTED: &[&str] = &[
        "system", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
        "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe", "fontdrvhost.exe",
        "dwm.exe", "explorer.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe",
        "runtimebroker.exe", "spoolsv.exe", "conhost.exe", "registry",
        "memory compression", "thoughtslayer.exe",
    ];
    let n = name.trim().to_ascii_lowercase();
    n.is_empty() || PROTECTED.iter().any(|p| *p == n)
}

/// How long a Freeze from this case lasts. A remote-control tool stays
/// frozen until you thaw it (0): an automatic thaw would hand the session
/// back to the caller. Every Freeze a case offers uses this one rule.
fn freeze_minutes(case: &Case) -> u32 {
    if case.guide == "remote-control" { 0 } else { crate::core::containment::DEFAULT_FREEZE_MINUTES }
}

/// The actions that fit a case, from its Field Guide entry and what's known
/// about its subject. Always ends with Explain and Dismiss.
pub fn actions_for(case: &Case) -> Vec<Action> {
    let s = &case.subject;
    let entry = field_guide::get(case.guide);
    let mut out: Vec<Action> = Vec::new();
    let mut push = |a: Action| if !out.contains(&a) { out.push(a) };
    if let (Some(ip), Some(p)) = (&s.ip, &s.process) {
        push(Action::Inspect { ip: ip.clone(), process: p.clone() });
    }
    // P5: the startup entry comes first — it's what brings the program back.
    if let Some(e) = s.startup.as_ref().filter(|e| e.loc.removable()) {
        push(Action::RemoveStartup(e.clone()));
    }
    let acts: &[Act] = entry.map_or(&[], |e| e.actions);
    for act in acts {
        match act {
            Act::Inspect => {}
            Act::RunAsAdmin => push(Action::RestartAsAdmin),
            Act::MarkFriend => if let Some(ip) = &s.ip { push(Action::MarkFriend(ip.clone())) },
            Act::MarkFoe => if let Some(ip) = &s.ip { push(Action::MarkFoe(ip.clone())) },
            Act::BlockIp => if let Some(ip) = s.ip.as_ref().filter(|ip| !never_block(ip)) { push(Action::BlockIp(ip.clone())) },
            Act::Unblock => if let Some(ip) = &s.ip { push(Action::UnblockIp(ip.clone())) },
            Act::Kick => if !s.keys.is_empty() { push(Action::Kick(s.keys.clone())) },
            Act::AllowForApp => if let (Some(p), Some(ip), Some(port)) = (&s.process, &s.ip, s.port) {
                push(Action::AllowForApp { process: p.clone(), ip: ip.clone(), port });
            },
            Act::ReviewPolicy => push(Action::GoTo(Place::Policy)),
            Act::EndProcess => if let Some(p) = s.process.as_ref().filter(|p| !is_protected_process(p)) {
                // FREEZE first: it stops the program too, and can be undone.
                // A remote-control tool stays frozen until you thaw it: an
                // automatic thaw would hand the session back to the caller.
                let minutes = freeze_minutes(case);
                if case.source != CaseSource::Frozen {
                    for &pid in s.pids.iter().take(3) {
                        push(Action::Freeze { pid, name: p.clone(), path: s.path.clone().unwrap_or_default(), minutes });
                    }
                }
                // A frozen program that has ended: nothing to end (its number
                // may be another program's now).
                if case.source != CaseSource::Frozen || s.paused {
                    for &pid in s.pids.iter().take(3) { push(Action::EndProcess { pid, name: p.clone() }); }
                }
            },
            Act::ScanFile => if let Some(path) = &s.path { push(Action::CopyText(path.clone())) },
            Act::CheckLocation => if let Some(path) = &s.path { push(Action::ShowFile(path.clone())) },
            Act::OpenIncidents => push(Action::GoTo(Place::Incidents)),
            Act::TrustDevice => if let Some(mac) = &s.mac { push(Action::TrustDevice { mac: mac.clone() }) },
            Act::ArmDeception => push(Action::ArmDeception),
            Act::UpdateLists => push(Action::UpdateLists),
        }
    }
    // CONTESTED: keep trusting, remove the mark, or block (below).
    if case.guide == "contested" {
        if let Some(ip) = &s.ip {
            push(Action::KeepTrusting(ip.clone()));
            push(Action::Unmark(ip.clone()));
        }
    }
    // A frozen program: thaw it (moved to the front below), or end it for good.
    if case.source == CaseSource::Frozen {
        if let (Some(&pid), Some(p)) = (s.pids.first(), &s.process) {
            push(Action::Thaw { pid, name: p.clone() });
            // Nothing to end once it has: its number may be another program's now.
            if s.paused && !is_protected_process(p) { push(Action::EndProcess { pid, name: p.clone() }); }
        }
    }
    // A serious live program can always be frozen, whatever flagged it
    // (identical to the EndProcess-path freeze, so `push` dedups it).
    if matches!(case.source, CaseSource::Connection | CaseSource::Incident) && case.concern >= Concern::High {
        if let Some(p) = s.process.as_ref().filter(|p| !is_protected_process(p)) {
            if let Some(&pid) = s.pids.first() {
                push(Action::Freeze { pid, name: p.clone(), path: s.path.clone().unwrap_or_default(),
                                      minutes: freeze_minutes(case) });
            }
        }
    }
    // A live flagged connection can always be cut, blocked, or declared a
    // false alarm, whatever flagged it.
    if case.source == CaseSource::Connection {
        if !s.keys.is_empty() { push(Action::Kick(s.keys.clone())); }
        if let Some(ip) = s.ip.as_ref().filter(|ip| !never_block(ip)) { push(Action::BlockIp(ip.clone())); }
        if let Some(ip) = &s.ip { push(Action::MarkFriend(ip.clone())); }
    }
    if case.source == CaseSource::Incident { push(Action::GoTo(Place::Incidents)); }
    // P9: a new program's digest.
    if case.source == CaseSource::Probation {
        if let Some(p) = s.process.as_ref().filter(|p| !is_protected_process(p)) {
            push(Action::ZtLearn(p.clone()));
            if let Some(&pid) = s.pids.first() {
                push(Action::Freeze { pid, name: p.clone(), path: s.path.clone().unwrap_or_default(),
                                      minutes: freeze_minutes(case) });
            }
        }
        if let Some(path) = &s.path { push(Action::ShowFile(path.clone())); }
    }
    // A4: anything about a program can be written down to show someone.
    if let Some(p) = s.process.as_ref().filter(|p| !p.trim().is_empty() && !p.starts_with('<')) {
        push(Action::CaseFile { process: p.clone(), headline: case.title.clone() });
    }
    push(Action::Explain(case.guide));
    match case.id.strip_prefix("probation|").and_then(|n| n.parse::<u64>().ok()) {
        Some(id) => push(Action::KeepWatching(id)),
        // A frozen program is never put away for good: nothing new ever
        // happens in its case, so a dismissal would hide it all session
        // (a remote-control tool frozen until you thaw it, too). Snooze stays.
        None if case.source == CaseSource::Frozen => {}
        None => push(Action::Dismiss { case: case.id.clone(), fresh: case.fresh }),
    }
    // THAW leads a frozen program's case.
    if let Some(i) = out.iter().position(|a| matches!(a, Action::Thaw { .. })) {
        let t = out.remove(i);
        out.insert(0, t);
    }
    out
}

fn now_unix() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs_f64()
}

// ── Dismissals (this session) ──────────────────────────────────────

/// Cases the user marked reviewed. Session-only on purpose: a flagged
/// connection that is still flagged after a restart should be seen again.
#[derive(Default)]
pub struct Dismissals {
    map: HashMap<String, f64>,
    /// "Remind me in 1 h": case → when it comes back (UNIX seconds).
    snoozed: HashMap<String, f64>,
}

impl Dismissals {
    pub fn dismiss(&mut self, case: &str, fresh: f64) { self.map.insert(case.to_string(), fresh); }
    pub fn restore(&mut self, case: &str) { self.map.remove(case); self.snoozed.remove(case); }
    /// Put a case away until `until` (UNIX seconds), whatever happens meanwhile.
    pub fn snooze(&mut self, case: &str, until: f64) {
        self.snoozed.insert(case.to_string(), until);
        // Bounded: a snooze that ended long ago has nothing left to do.
        if self.snoozed.len() > 256 {
            let now = now_unix();
            self.snoozed.retain(|_, u| *u > now);
        }
    }
    /// Hidden until something newer happens in the case, or while snoozed.
    pub fn hides(&self, case: &Case) -> bool {
        self.map.get(&case.id).map_or(false, |&f| case.fresh <= f)
            || self.snoozed.get(&case.id).map_or(false, |&u| now_unix() < u)
    }
    pub fn len(&self) -> usize { self.map.len() }
    pub fn is_empty(&self) -> bool { self.map.is_empty() }
}

// ── History ────────────────────────────────────────────────────────

fn undo_default_true() -> bool { true }

/// How to reverse a recorded action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum UndoOp {
    Unblock(String),
    Block(String),
    RestoreMark { ip: String, prev: Option<Classification> },
    /// Undo "Allow for this app": takes back exactly what the allow added
    /// (`cidr`: the address; `port`: the port, when the policy lists ports).
    /// Records written before these fields existed undo the address, as they did.
    RemoveAllow { process: String, ip: String, remove_policy: bool,
                  #[serde(default = "undo_default_true")] cidr: bool,
                  #[serde(default)] port: Option<u16> },
    SetDeviceTrust { mac: String, trusted: bool },
    DisarmDeception,
    Restore { case: String },
    /// Undo a FREEZE.
    Thaw { pid: u32, name: String },
    /// Undo adding a tuning rule.
    DropTuneRule { tag: String, process: String, publisher: String },
    /// Undo removing a tuning rule.
    ReaddTuneRule { tag: String, process: String, publisher: String },
    /// Undo removing a startup entry (P5).
    RestoreStartup { entry: crate::core::persistence::Entry, moved_to: Option<String> },
    /// Undo a Zero-Trust policy learned from a probation card (P9).
    DropPolicy { process: String },
    /// Undo "keep watching" (P9).
    Unreview(u64),
    /// Undo an extended freeze (U4): move the thaw back.
    ShortenFreeze { pid: u32, minutes: u32 },
    /// Undo closing a door (EXPOSURE): remove the block rules.
    OpenDoor { target: crate::core::door_fix::Target, scope: crate::core::door_fix::Scope },
    /// Undo reopening a door: add the block rules again.
    CloseDoor { target: crate::core::door_fix::Target, scope: crate::core::door_fix::Scope },
    /// Undo turning a feature off: put back exactly what was there.
    RestoreFeature { label: String, priors: Vec<crate::core::feature_switch::Prior> },
    /// Undo that restore: turn it off again.
    TurnOffFeature { target: crate::core::door_fix::Target, feature: crate::core::feature_switch::Feature },
    /// Undo switching hostname lookups: set them back.
    SetHostnameLookups(bool),
    SetAutostart(bool),
    /// Undo trusting a program.
    UntrustProgram(String),
    /// Undo taking a program's trust away: give back exactly that trust.
    RetrustProgram(crate::core::tracker::TrustedProgram),
    /// Undo a THAW: freeze it again (the PID is checked again first).
    Refreeze { pid: u32, name: String, path: String, minutes: u32 },
    /// Undo "keep trusting": show the threat-list conflict again.
    Recontest(String),
    /// Undo blocking a program.
    UnblockProgram { name: String, path: String },
    /// Undo lifting a program's block.
    BlockProgram { name: String, path: String },
    /// Undo a ContainTree hold (BATCH4 I-3): lift it now.
    LiftContainment { incident: u64, names: String },
}

impl UndoOp {
    pub fn label(&self) -> String {
        match self {
            UndoOp::Unblock(ip) => format!("unblock {}", ip),
            UndoOp::Block(ip) => format!("block {} again", ip),
            UndoOp::RestoreMark { ip, prev } => match prev {
                Some(c) => format!("put {} back to {}", ip, c),
                None => format!("remove your mark on {}", ip),
            },
            UndoOp::RemoveAllow { process, ip, cidr: false, port: Some(p), .. } => format!("remove port {} ({}) from {}'s allow-list", p, ip, process),
            UndoOp::RemoveAllow { process, ip, port: Some(p), .. } => format!("remove {} and port {} from {}'s allow-list", ip, p, process),
            UndoOp::RemoveAllow { process, ip, .. } => format!("remove {} from {}'s allow-list", ip, process),
            UndoOp::SetDeviceTrust { trusted, .. } => if *trusted { "trust the device again".into() } else { "stop trusting the device".into() },
            UndoOp::DisarmDeception => "disarm DECEPTION".into(),
            UndoOp::Restore { .. } => "put it back on the list".into(),
            UndoOp::Thaw { name, .. } => format!("thaw {}", name),
            UndoOp::Refreeze { name, minutes: 0, .. } => format!("freeze {} again (until you thaw it)", name),
            UndoOp::Refreeze { name, minutes, .. } => format!("freeze {} again ({} min)", name, minutes),
            UndoOp::Recontest(ip) => format!("show {}'s threat-list conflict again", ip),
            UndoOp::DropTuneRule { tag, process, .. } => format!("raise {} for {} again", tag, process),
            UndoOp::ReaddTuneRule { tag, process, .. } => format!("stop raising {} for {} again", tag, process),
            UndoOp::RestoreStartup { entry, .. } => format!("put \"{}\" back in {}", entry.name, entry.loc.label()),
            UndoOp::DropPolicy { process } => format!("remove the Zero-Trust policy for {}", process),
            UndoOp::Unreview(_) => "put the new-program card back".into(),
            UndoOp::ShortenFreeze { minutes, .. } => format!("thaw {} min sooner again", minutes),
            UndoOp::OpenDoor { target, scope } => format!("reopen {} {}", target.name, scope.label()),
            UndoOp::CloseDoor { target, scope } => format!("close {} {} again", target.name, scope.label()),
            UndoOp::RestoreFeature { label, .. } => format!("turn {} back on as it was", label),
            UndoOp::TurnOffFeature { feature, .. } => format!("turn {} off again", feature.label),
            UndoOp::SetHostnameLookups(on) => format!("turn hostname lookups {} again", if *on { "on" } else { "off" }),
            UndoOp::SetAutostart(on) => format!("turn Start with Windows {} again", if *on { "on" } else { "off" }),
            UndoOp::UntrustProgram(n) => format!("stop trusting {}", n),
            UndoOp::RetrustProgram(t) => format!("trust {} again", t.name),
            UndoOp::UnblockProgram { name, .. } => format!("unblock {}", name),
            UndoOp::BlockProgram { name, .. } => format!("block {} again", name),
            UndoOp::LiftContainment { names, .. } => format!("lift the containment of {}", names),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionRecord {
    pub id:      u64,
    /// UNIX seconds.
    pub ts:      f64,
    pub what:    String,
    pub outcome: String,
    pub ok:      bool,
    #[serde(default)]
    pub undo:    Option<UndoOp>,
    #[serde(default)]
    pub undone:  bool,
}

#[derive(Serialize, Deserialize, Default)]
struct HistoryFile {
    #[serde(default)]
    records: Vec<ActionRecord>,
}

/// Every manual action taken, newest last, persisted (bounded).
pub struct History {
    path:    PathBuf,
    records: VecDeque<ActionRecord>,
    next_id: u64,
    dirty:   bool,
}

impl History {
    pub fn new(data_dir: &Path) -> Self {
        let mut h = Self { path: data_dir.join("action_history.json"), records: VecDeque::new(), next_id: 1, dirty: false };
        if let Some(text) = crate::utils::fsx::read_store(&h.path) {
            match serde_json::from_str::<HistoryFile>(&text) {
                Ok(f) => {
                    for mut r in f.records {
                        // Dismissals are per-session; their undo means nothing now.
                        if matches!(r.undo, Some(UndoOp::Restore { .. })) { r.undo = None; }
                        h.next_id = h.next_id.max(r.id + 1);
                        h.records.push_back(r);
                    }
                    while h.records.len() > HISTORY_CAP { h.records.pop_front(); }
                }
                Err(_) => { let _ = crate::utils::fsx::quarantine(&h.path); }
            }
        }
        h
    }

    pub fn record(&mut self, ts: f64, what: impl Into<String>, outcome: impl Into<String>, ok: bool, undo: Option<UndoOp>) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.records.push_back(ActionRecord { id, ts, what: what.into(), outcome: outcome.into(), ok, undo, undone: false });
        while self.records.len() > HISTORY_CAP { self.records.pop_front(); }
        self.dirty = true;
        id
    }

    /// The undo for record `id`, if it has one that hasn't been used; marks it used.
    pub fn take_undo(&mut self, id: u64) -> Option<UndoOp> {
        let r = self.records.iter_mut().find(|r| r.id == id && !r.undone)?;
        let op = r.undo.clone()?;
        r.undone = true;
        self.dirty = true;
        Some(op)
    }

    /// The undo for `id` did not go through: offer it again. An undo is used
    /// up only once it has worked (a failed restore used to vanish for good).
    pub fn rearm_undo(&mut self, id: u64) {
        if let Some(r) = self.records.iter_mut().find(|r| r.id == id && r.undone) {
            r.undone = false;
            self.dirty = true;
        }
    }

    /// The same for an undo whose failure is only known later (it ran on a
    /// worker): the newest used-up undo that `is` matches is offered again.
    pub fn rearm_matching(&mut self, is: impl Fn(&UndoOp) -> bool) {
        if let Some(r) = self.records.iter_mut().rev().find(|r| r.undone && r.undo.as_ref().map_or(false, &is)) {
            r.undone = false;
            self.dirty = true;
        }
    }

    /// Newest first.
    pub fn recent(&self) -> impl Iterator<Item = &ActionRecord> { self.records.iter().rev() }
    pub fn len(&self) -> usize { self.records.len() }
    pub fn is_empty(&self) -> bool { self.records.is_empty() }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        self.dirty = false;
        self.persist();
    }

    pub fn flush(&self) { self.persist(); }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        let file = HistoryFile { records: self.records.iter().cloned().collect() };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_undo_that_failed_is_offered_again() {
        let dir = std::env::temp_dir().join(format!("ts_actions_rearm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        let mut h = History::new(&dir);
        let a = h.record(1.0, "Block 5.6.7.8", "requested", true, Some(UndoOp::Unblock("5.6.7.8".into())));
        assert!(h.take_undo(a).is_some());
        assert_eq!(h.take_undo(a), None, "used up");
        h.rearm_undo(a);
        assert_eq!(h.take_undo(a), Some(UndoOp::Unblock("5.6.7.8".into())), "offered again after a failure");
        // By kind, for an undo whose failure a worker reports later.
        h.rearm_matching(|u| matches!(u, UndoOp::Unblock(ip) if ip == "5.6.7.8"));
        assert!(h.take_undo(a).is_some());
        let _ = fs::remove_dir_all(&dir);
    }
    use crate::core::correlation::ChainStep;
    use crate::core::models::GeoInfo;
    use crate::core::signal::SignalKind;

    fn rec(ip: &str, process: &str, pid: u32, cls: Classification) -> ConnectionRecord {
        ConnectionRecord {
            key: ConnectionKey { protocol: "TCP".into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: 50000 + pid as u16,
                                 remote_addr: ip.into(), remote_port: 443 },
            pid, state: "ESTABLISHED".into(), classification: cls, process_name: process.into(),
            process_path: format!(r"C:\apps\{process}"), parent_process_name: String::new(),
            geo: GeoInfo { asn: "AS64500 Example".into(), country_code: "NL".into(), ..Default::default() },
            first_seen: 1000.0 + pid as f64, last_seen: 1000.0, blocked: false, honeypot_suspect: false,
            intel_hit: cls == Classification::Foe, policy_violation: false, signed: false, sig_pending: false,
            signer: String::new(), spawn_chain: vec!["explorer.exe".into()], tx_bytes: 0, rx_bytes: 0, inbound: false,
            verdict_reason: String::new(), habit: Default::default(), evidence: Default::default(),
            intent: Default::default(),
        }
    }

    fn alert(id: u64, msg: &str, ip: Option<&str>, exe: Option<&str>) -> AlertInput {
        AlertInput {
            id, time: "12:00:00".into(), message: msg.into(),
            guide: field_guide::for_message(msg).map(|e| e.id).unwrap_or("alert-warn"),
            ip: ip.map(Into::into), exe: exe.map(Into::into),
        }
    }

    const SYS_OK: SystemState = SystemState { elevated: true, etw: true, etw_bytes: true };

    #[test]
    fn hostname_lookups_ask_first_only_when_they_start_network_use() {
        let (off, on) = (Action::SetHostnameLookups(false), Action::SetHostnameLookups(true));
        assert_eq!(off.risk(), Risk::Undoable, "switching off is immediate and logged");
        assert_eq!(on.risk(), Risk::Confirm, "switching on uses the network: asks first");
        assert!(off.is_logged() && on.is_logged());
        assert_eq!((off.label(), on.label()), ("Turn hostname lookups off".to_string(), "Turn hostname lookups on".to_string()));
        assert!(on.detail().contains("owns the address"), "the risk is named before YES");
        assert_eq!(UndoOp::SetHostnameLookups(true).label(), "turn hostname lookups on again");
    }

    #[test]
    fn a_foe_connection_becomes_one_case_with_its_reason() {
        let records = vec![rec("5.6.7.8", "evil.exe", 10, Classification::Foe),
                           rec("5.6.7.8", "evil.exe", 11, Classification::Foe),
                           rec("9.9.9.9", "chrome.exe", 12, Classification::Unknown)];
        let alerts = vec![alert(1, "evil.exe \u{2192} 5.6.7.8:443 (blocklist: firehol)", Some("5.6.7.8"), Some("evil.exe"))];
        let cases = build_cases(&records, &[], &alerts, &[], &[], SYS_OK);
        assert_eq!(cases.len(), 1, "the alert folds into the connection case: {:?}", cases.iter().map(|c| &c.id).collect::<Vec<_>>());
        let c = &cases[0];
        assert_eq!((c.source, c.guide, c.count), (CaseSource::Connection, "intel", 2));
        assert!(c.evidence.iter().any(|e| e.starts_with("Why:")) && c.evidence.iter().any(|e| e.contains("NOT signed")));
        let acts = actions_for(c);
        assert!(acts.contains(&Action::BlockIp("5.6.7.8".into())));
        assert!(acts.iter().any(|a| matches!(a, Action::Kick(k) if k.len() == 2)));
        assert!(acts.contains(&Action::MarkFriend("5.6.7.8".into())), "false-alarm path");
        assert!(matches!(acts.last(), Some(Action::Dismiss { .. })));
    }

    #[test]
    fn the_timeline_gathers_what_names_the_subject() {
        let s = Subject { process: Some("tool.exe".into()), ip: Some("203.0.113.9".into()), ..Default::default() };
        let alerts = vec![
            (30.0, 3u8, "[T1071] DIRECT-IP: tool.exe \u{2192} 203.0.113.9:443".to_string()),
            (10.0, 1u8, "BASELINE: other.exe \u{2192} 1.1.1.1".to_string()),
            (20.0, 2u8, "HONEYPOT: 203.0.113.9 looks like a trap".to_string()),
        ];
        let hist = vec![(40.0, "Freeze tool.exe (30 min)".to_string()), (50.0, "Thaw tool.exe".to_string()),
                        (45.0, "Block 203.0.113.9".to_string()), (46.0, "Block 8.8.8.8".to_string())];
        let t = case_timeline(&s, &alerts, &hist);
        assert_eq!(t.iter().map(|e| e.ts).collect::<Vec<_>>(), vec![20.0, 30.0, 40.0, 45.0, 50.0], "oldest first, only its own");
        assert_eq!(t[0].kind, TimelineKind::Alert(2));
        assert_eq!(t[2].kind, TimelineKind::Frozen);
        assert_eq!(t[3].kind, TimelineKind::Action);
        assert_eq!(t[4].kind, TimelineKind::Thawed);
        assert!(case_timeline(&Subject::default(), &alerts, &hist).is_empty(), "no subject, no strip");
    }

    #[test]
    fn a_probation_card_offers_watching_learning_and_freezing() {
        let card = crate::core::probation::Card {
            id: 7, name: "tool.exe".into(), path: r"C:\Users\a\Downloads\tool.exe".into(), started: 0.0, ended: 600.0,
            lines: vec!["No detections.".into()], flagged: false, reviewed: false,
        };
        let c = probation_case(&card, vec![42]);
        assert_eq!((c.source, c.concern, c.id.as_str()), (CaseSource::Probation, Concern::Low, "probation|7"));
        let acts = actions_for(&c);
        assert!(acts.contains(&Action::ZtLearn("tool.exe".into())));
        assert!(acts.iter().any(|a| matches!(a, Action::Freeze { pid: 42, .. })));
        assert!(acts.contains(&Action::ShowFile(card.path.clone())));
        assert_eq!(acts.last(), Some(&Action::KeepWatching(7)), "keep watching replaces dismiss");
        assert!(!acts.iter().any(|a| matches!(a, Action::Dismiss { .. })));
        let flagged = probation_case(&crate::core::probation::Card { flagged: true, ..card }, Vec::new());
        assert_eq!(flagged.concern, Concern::Medium);
        assert!(!actions_for(&flagged).iter().any(|a| matches!(a, Action::Freeze { .. })), "nothing running, nothing to freeze");
        // The recommendation: keep watching when quiet, freeze when flagged and running.
        assert!(matches!(recommend(&c, &acts), Some((i, _)) if acts[i] == Action::KeepWatching(7)));
        let hot = probation_case(&crate::core::probation::Card { flagged: true, ..crate::core::probation::Card {
            id: 8, name: "tool.exe".into(), path: "t".into(), started: 0.0, ended: 1.0, lines: vec![], flagged: true, reviewed: false } }, vec![42]);
        let ha = actions_for(&hot);
        assert!(matches!(recommend(&hot, &ha), Some((i, _)) if matches!(ha[i], Action::Freeze { .. })));
    }

    #[test]
    fn alerts_group_by_kind_and_subject_and_incidents_absorb_theirs() {
        let alerts = vec![
            alert(1, "[T1571] BASELINE: app.exe \u{2192} new remote port 4444", None, Some("app.exe")),
            alert(2, "[T1571] BASELINE: app.exe \u{2192} new remote port 5555", None, Some("app.exe")),
            alert(3, "[T1071] DIRECT-IP: other.exe \u{2192} 45.1.2.3:443", Some("45.1.2.3"), Some("other.exe")),
            alert(4, "[T1059] INTEGRITY: suspicious spawn chain", None, Some("powershell.exe")),
        ];
        let inc = Incident {
            id: 7, process: "powershell.exe".into(), pids: vec![20], remotes: vec![],
            chain: vec![ChainStep { ts: 1.0, kind: SignalKind::SpawnChain, technique: "T1059", severity: 85,
                                    remote: None, detail: "INTEGRITY: suspicious spawn chain".into(), count: 1 }],
            first_seen: 1.0, last_seen: 2.0, members: vec![(20, "powershell.exe".into())], ancestors: vec![],
        };
        let cases = build_cases(&[], &[&inc], &alerts, &[], &[], SYS_OK);
        let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
        assert!(ids.contains(&"inc|7"));
        assert!(ids.contains(&"alert|baseline|app.exe"));
        assert!(ids.contains(&"alert|direct-ip|other.exe"));
        assert_eq!(cases.len(), 3, "the powershell alert is part of its incident: {ids:?}");
        let base = cases.iter().find(|c| c.id == "alert|baseline|app.exe").unwrap();
        assert_eq!(base.count, 2);
        assert!(cases.iter().find(|c| c.id == "inc|7").unwrap().story.is_some());
        // More serious first: the incident outranks the LOW baseline note.
        assert!(ids.iter().position(|i| *i == "inc|7") < ids.iter().position(|i| *i == "alert|baseline|app.exe"));
    }

    #[test]
    fn reduced_protection_shows_as_low_cases() {
        let cases = build_cases(&[], &[], &[], &[], &[], SystemState { elevated: false, etw: false, etw_bytes: false });
        let ids: Vec<&str> = cases.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["sys|elevated", "sys|etw"]);
        assert!(cases.iter().all(|c| c.concern == Concern::Low));
    }

    #[test]
    fn dangerous_actions_ask_first_and_protected_programs_are_never_offered() {
        assert_eq!(Action::EndProcess { pid: 5, name: "x.exe".into() }.risk(), Risk::Confirm);
        assert_eq!(Action::UpdateLists.risk(), Risk::Confirm, "uses the network");
        assert_eq!(Action::ArmDeception.risk(), Risk::Confirm, "changes exposure");
        assert_eq!(Action::BlockIp("192.168.1.1".into()).risk(), Risk::Confirm, "could cut off the router");
        assert_eq!(Action::BlockIp("5.6.7.8".into()).risk(), Risk::Undoable);
        assert_eq!(Action::Inspect { ip: "1.1.1.1".into(), process: "a".into() }.risk(), Risk::Safe);
        assert!(!Action::ShowFile("x".into()).is_logged());
        let mut c = system_case("x", "masquerade", Concern::Critical, "t", "w");
        c.subject = Subject { ip: Some("127.0.0.1".into()), process: Some("svchost.exe".into()), pids: vec![900],
                              path: Some(r"C:\evil\svchost.exe".into()), ..Default::default() };
        c.source = CaseSource::Alert;
        c.fresh = 5.0;
        let acts = actions_for(&c);
        assert!(!acts.iter().any(|a| matches!(a, Action::EndProcess { .. })), "svchost is protected");
        assert!(!acts.iter().any(|a| matches!(a, Action::BlockIp(_))), "never block loopback");
        assert!(acts.contains(&Action::ShowFile(r"C:\evil\svchost.exe".into())));
        assert!(acts.contains(&Action::CopyText(r"C:\evil\svchost.exe".into())));
        assert!(is_protected_process("") && is_protected_process("LSASS.EXE") && !is_protected_process("evil.exe"));
    }

    #[test]
    fn freeze_comes_before_end_and_frozen_programs_are_cases() {
        let records = vec![rec("5.6.7.8", "evil.exe", 10, Classification::Foe)];
        let cases = build_cases(&records, &[], &[], &[], &[], SYS_OK);
        let acts = actions_for(&cases[0]);
        let fi = acts.iter().position(|a| matches!(a, Action::Freeze { pid: 10, minutes: 30, .. }));
        assert!(fi.is_some(), "a HIGH flagged program can be frozen: {acts:?}");
        assert_eq!(Action::Freeze { pid: 1, name: "x".into(), path: String::new(), minutes: 0 }.risk(), Risk::Confirm);
        assert_eq!(Action::Freeze { pid: 1, name: "x".into(), path: String::new(), minutes: 120 }.label(), "Freeze x (2 h)");
        // Protected programs are never offered a freeze.
        let mut svc = rec("5.6.7.8", "svchost.exe", 11, Classification::Foe);
        svc.process_path = r"C:\Windows\System32\svchost.exe".into();
        let c = build_cases(&[svc], &[], &[], &[], &[], SYS_OK);
        assert!(!actions_for(&c[0]).iter().any(|a| matches!(a, Action::Freeze { .. })));
        // A frozen program is its own case, with THAW first.
        let fz = FrozenInput { pid: 42, name: "evil.exe".into(), path: r"C:\t\evil.exe".into(),
                               remaining: "auto-thaw in 5 min".into(), since: "12:00".into(), suspended: true, jailed: true };
        let c = build_cases(&[], &[], &[], &[], &[fz], SYS_OK);
        assert_eq!(c[0].id, "frozen|42");
        assert_eq!(c[0].title, "evil.exe is frozen (auto-thaw in 5 min)");
        let acts = actions_for(&c[0]);
        assert_eq!(acts[0], Action::Thaw { pid: 42, name: "evil.exe".into() });
        assert!(!acts.iter().any(|a| matches!(a, Action::Freeze { .. })), "no freezing what is frozen");
        assert!(acts.iter().any(|a| matches!(a, Action::EndProcess { pid: 42, .. })));
        assert!(!acts.iter().any(|a| matches!(a, Action::Dismiss { .. })),
            "a frozen program is never put away for good (only snoozed)");
        // It ended while frozen: only its jail is left, and the case says so.
        let gone = FrozenInput { pid: 43, name: "evil.exe".into(), path: r"C:\t\evil.exe".into(),
                                 remaining: String::new(), since: "12:00".into(), suspended: false, jailed: true };
        let c = build_cases(&[], &[], &[], &[], &[gone], SYS_OK);
        assert_eq!(c[0].title, "evil.exe has ended, but its network jail is still in place");
        assert!(!c[0].evidence.iter().any(|e| e.contains("Running again")), "{:?}", c[0].evidence);
        let acts = actions_for(&c[0]);
        assert!(!acts.iter().any(|a| matches!(a, Action::EndProcess { .. })), "nothing to end: its number may be another program's");
        let (i, why) = recommend(&c[0], &acts).unwrap();
        assert!(matches!(acts[i], Action::Thaw { pid: 43, .. }) && why.contains("ended"), "{why}");
    }

    #[test]
    fn an_incident_freezes_its_own_program_never_a_relatives_file() {
        // chrome.exe (pid 30) started evil.exe (pid 31); chrome's record comes
        // first and evil.exe's signal came first.
        let mut chrome = rec("5.6.7.8", "chrome.exe", 30, Classification::Unknown);
        chrome.process_path = r"C:\Program Files\Google\chrome.exe".into();
        let mut evil = rec("5.6.7.8", "evil.exe", 31, Classification::Unknown);
        evil.process_path = r"C:\Users\a\Downloads\evil.exe".into();
        let inc = Incident {
            id: 9, process: "evil.exe".into(), pids: vec![31, 30], remotes: vec!["5.6.7.8".into()],
            chain: vec![ChainStep { ts: 1.0, kind: SignalKind::SpawnChain, technique: "T1059", severity: 85,
                                    remote: None, detail: "INTEGRITY: suspicious spawn chain".into(), count: 1 }],
            first_seen: 1.0, last_seen: 2.0,
            members: vec![(30, "chrome.exe".into()), (31, "evil.exe".into())], ancestors: vec![],
        };
        let c = build_cases(&[chrome, evil], &[&inc], &[], &[], &[], SYS_OK);
        let c = c.iter().find(|c| c.id == "inc|9").unwrap();
        assert_eq!(c.subject.process.as_deref(), Some("evil.exe"));
        assert_eq!(c.subject.pids, vec![31], "only the subject's own pids");
        assert_eq!(c.subject.path.as_deref(), Some(r"C:\Users\a\Downloads\evil.exe"), "its own file, not chrome's");
        for a in actions_for(c) {
            if let Action::Freeze { pid, path, .. } = &a {
                assert_eq!((*pid, path.as_str()), (31, r"C:\Users\a\Downloads\evil.exe"), "{a:?}");
            }
        }
    }

    #[test]
    fn a_remote_control_tool_is_never_offered_an_auto_thaw() {
        let mut r = rec("5.6.7.8", "anydesk.exe", 40, Classification::Foe);
        r.intel_hit = false;
        let alerts = vec![AlertInput { id: 1, time: "12:00:00".into(), message: "REMOTE CONTROL: anydesk.exe".into(),
                                       guide: "remote-control", ip: Some("5.6.7.8".into()), exe: Some("anydesk.exe".into()) }];
        let cases = build_cases(&[r], &[], &alerts, &[], &[], SYS_OK);
        let c = &cases[0];
        assert_eq!((c.source, c.guide), (CaseSource::Connection, "remote-control"));
        let freezes: Vec<u32> = actions_for(c).iter().filter_map(|a| match a { Action::Freeze { minutes, .. } => Some(*minutes), _ => None }).collect();
        assert!(!freezes.is_empty());
        assert!(freezes.iter().all(|&m| m == 0), "until you thaw it, every time: {freezes:?}");
    }

    #[test]
    fn an_alert_about_another_program_on_a_flagged_address_stays_its_own() {
        let records = vec![rec("5.6.7.8", "chrome.exe", 50, Classification::Foe)];
        let alerts = vec![alert(1, "[T1071] DIRECT-IP: evil.exe \u{2192} 5.6.7.8:443", Some("5.6.7.8"), Some("evil.exe"))];
        let cases = build_cases(&records, &[], &alerts, &[], &[], SYS_OK);
        let foe = cases.iter().find(|c| c.source == CaseSource::Connection).unwrap();
        assert!(!foe.evidence.iter().any(|e| e.contains("evil.exe")), "chrome's case doesn't borrow evil.exe's why: {:?}", foe.evidence);
        assert!(cases.iter().any(|c| c.source == CaseSource::Alert && c.subject.process.as_deref() == Some("evil.exe")),
            "evil.exe's detection stays a case of its own: {:?}", cases.iter().map(|c| &c.id).collect::<Vec<_>>());
        // An alert naming no program still explains the address's case.
        let alerts = vec![alert(2, "[T1071] DIRECT-IP: 5.6.7.8:443", Some("5.6.7.8"), None)];
        assert_eq!(build_cases(&records, &[], &alerts, &[], &[], SYS_OK).len(), 1);
    }

    #[test]
    fn every_state_change_is_logged_with_a_real_undo() {
        assert_eq!(Action::KeepTrusting("1.2.3.4".into()).risk(), Risk::Undoable);
        assert!(Action::KeepTrusting("1.2.3.4".into()).is_logged(), "silencing a threat-list conflict is in HISTORY");
        assert_eq!(UndoOp::Recontest("1.2.3.4".into()).label(), "show 1.2.3.4's threat-list conflict again");
        assert_eq!(UndoOp::Refreeze { pid: 1, name: "a.exe".into(), path: String::new(), minutes: 0 }.label(),
                   "freeze a.exe again (until you thaw it)");
        assert_eq!(UndoOp::Refreeze { pid: 1, name: "a.exe".into(), path: String::new(), minutes: 12 }.label(),
                   "freeze a.exe again (12 min)");
    }

    #[test]
    fn triage_answers_the_three_questions_and_recommends_one_action() {
        use crate::core::evidence::{Evidence, Factor, Habit};
        // Unsigned, in Downloads, going somewhere new: all three look wrong.
        let mut r = rec("5.6.7.8", "evil.exe", 10, Classification::Foe);
        r.process_path = r"C:\Users\a\Downloads\evil.exe".into();
        r.habit = Habit::NewNetwork;
        let t = triage_for(&r);
        assert_eq!(t.len(), 3);
        assert!(t.iter().all(|x| x.mark == Mark::Bad), "{t:?}");
        let cases = build_cases(&[r.clone()], &[], &[], &[], &[], SYS_OK);
        let acts = actions_for(&cases[0]);
        let (i, why) = recommend(&cases[0], &acts).unwrap();
        assert!(matches!(acts[i], Action::Freeze { pid: 10, .. }), "{:?}", acts[i]);
        assert!(why.contains("3 of the questions"));
        // A signed, installed program with its usual habits: all good.
        let mut ok = rec("9.9.9.9", "tool.exe", 11, Classification::Unknown);
        ok.process_path = r"C:\Program Files\Tool\tool.exe".into();
        ok.signed = true; ok.signer = "Tool Ltd".into(); ok.habit = Habit::KnownNetwork;
        let t = triage_for(&ok);
        assert!(t.iter().all(|x| x.mark == Mark::Good), "{t:?}");
        let alerts = vec![alert(1, "[T1571] BASELINE: tool.exe \u{2192} new remote port 4444", None, Some("tool.exe"))];
        let c = build_cases(&[ok.clone()], &[], &alerts, &[], &[], SYS_OK);
        let acts = actions_for(&c[0]);
        let (i, _) = recommend(&c[0], &acts).unwrap();
        assert!(matches!(acts[i], Action::Dismiss { .. }), "all good + low concern \u{2192} reviewed: {:?}", acts[i]);
        // An impostor is caught by the second question.
        let mut imp = ok.clone();
        imp.evidence = Evidence { factors: vec![Factor { weight: -60, text: "looks like an impostor: x".into() }], ..Default::default() };
        assert_eq!(triage_for(&imp)[1].mark, Mark::Bad);
        // System case: turn the protection on.
        let sys = build_cases(&[], &[], &[], &[], &[], SystemState { elevated: false, etw: true, etw_bytes: true });
        let acts = actions_for(&sys[0]);
        let (i, _) = recommend(&sys[0], &acts).unwrap();
        assert_eq!(acts[i], Action::RestartAsAdmin);
        // Windows itself.
        let mut sysrec = rec("1.2.3.4", "System", 4, Classification::Unknown);
        sysrec.process_path.clear();
        assert_eq!(triage_for(&sysrec)[0].question, "What is it?");
    }

    #[test]
    fn impact_says_what_an_action_would_touch() {
        let i = ImpactInput {
            ip_hosts: vec!["discord.com".into(), "cdn.discordapp.com".into()],
            ip_programs_now: vec!["Discord.exe".into()],
            ip_programs_history: 3,
            ip_org: "AS13335 Cloudflare, Inc.".into(),
            windows: vec!["Untitled - Notepad".into()],
            door_programs: vec!["System".into()],
        };
        let d = impact_lines(&Action::CloseDoor {
            target: crate::core::door_fix::Target::for_door(true, 445), scope: crate::core::door_fix::Scope::Public }, &i);
        assert!(d[0].contains("can't open this PC's shared folders") && d[1].contains("can still use"), "{d:?}");
        assert!(d[2].contains("Held open by System") && d[2].contains("only other computers"), "{d:?}");
        let p = impact_lines(&Action::CloseDoor {
            target: crate::core::door_fix::Target::for_door(true, 5040), scope: crate::core::door_fix::Scope::Everywhere },
            &ImpactInput::default());
        assert_eq!(p.len(), 2, "a single port: what stops, what stays");
        let b = impact_lines(&Action::BlockIp("1.2.3.4".into()), &i);
        assert_eq!(b.len(), 4, "{b:?}");
        assert!(b[0].contains("discord.com, cdn.discordapp.com") && b[0].contains("those sites"));
        assert!(b[3].contains("shared network"));
        let e = impact_lines(&Action::EndProcess { pid: 5, name: "notepad.exe".into() }, &i);
        assert!(e[0].contains("1 open window (Untitled - Notepad)") && e[0].contains("unsaved work"));
        let f = impact_lines(&Action::Freeze { pid: 5, name: "n".into(), path: String::new(), minutes: 30 }, &i);
        assert!(f[0].contains("stop responding until you thaw it"));
        assert!(impact_lines(&Action::Explain("x"), &i).is_empty());
        let none = impact_lines(&Action::EndProcess { pid: 5, name: "x".into() }, &ImpactInput::default());
        assert_eq!(none, vec!["It has no open windows.".to_string()]);
    }

    #[test]
    fn dismissed_cases_return_when_something_new_happens() {
        let mut d = Dismissals::default();
        let mut c = system_case("alert|dga|x.exe", "dga", Concern::High, "t", "w");
        c.fresh = 10.0;
        d.dismiss(&c.id, c.fresh);
        assert!(d.hides(&c));
        c.fresh = 11.0;
        assert!(!d.hides(&c), "a newer alert brings it back");
        d.restore(&c.id);
        c.fresh = 5.0;
        assert!(!d.hides(&c));
    }

    #[test]
    fn history_persists_undo_once_and_quarantines_corrupt_store() {
        let dir = std::env::temp_dir().join(format!("ts_actions_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        {
            let mut h = History::new(&dir);
            let a = h.record(1.0, "Block 5.6.7.8", "requested", true, Some(UndoOp::Unblock("5.6.7.8".into())));
            h.record(2.0, "Dismiss", "hidden", true, Some(UndoOp::Restore { case: "c".into() }));
            assert_eq!(h.take_undo(a), Some(UndoOp::Unblock("5.6.7.8".into())));
            assert_eq!(h.take_undo(a), None, "an undo runs once");
            h.flush();
        }
        let mut h2 = History::new(&dir);
        assert_eq!(h2.len(), 2);
        assert!(h2.recent().all(|r| !matches!(r.undo, Some(UndoOp::Restore { .. }))), "session-only undo dropped");
        let next = h2.record(3.0, "x", "y", true, None);
        assert_eq!(next, 3, "ids continue after a restart");
        fs::write(dir.join("action_history.json"), b"{ broken").unwrap();
        assert!(History::new(&dir).is_empty());
        assert!(!dir.join("action_history.json").exists(), "moved aside, not overwritten");
        let _ = fs::remove_dir_all(&dir);
    }
}
