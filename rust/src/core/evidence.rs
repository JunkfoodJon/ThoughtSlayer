//! Evidence ledger — *why* a connection is what it is
//! (INTELLIGENCE_BATCH2_PLAN C1 + C2).
//!
//! `classify_ext` answers FRIEND / FOE / UNKNOWN by the first rule that
//! matches, and UNKNOWN came with no reason at all — so it covered everything
//! from a signed browser fetching its own page to an unsigned binary in Temp
//! dialling a raw address. This module gathers the facts the detectors already
//! know about one connection into a **visible, hand-weighted ledger**:
//!
//! - every fact is a `Factor { weight, text }` in plain words;
//! - the sum is a score, and the number of independent facts sets a
//!   confidence, so "why" is always one glance away;
//! - there is no hidden model: the table below *is* the logic.
//!
//! On top of it sits **ROUTINE** (C2): an *earned* explanation for an UNKNOWN
//! connection that every fact accounts for — verified publisher, a proper
//! install location, the program's usual self, a destination it resolved
//! itself or always uses, never involved in a detection. ROUTINE is not a
//! trust verdict (classification stays UNKNOWN and every detector still
//! watches); it lets UNKNOWN mean "not yet explained" instead of "everything".
//!
//! Pure: the caller gathers `EvidenceInput`, this returns `Evidence`.

use crate::core::identity::{PathClass, Standing};
use crate::core::models::Classification;

/// Seconds after connect before a missing DNS lookup counts as "nobody
/// resolved it" (DNS provenance judges at 5 s; ETW delivery can lag).
pub const DNS_SETTLE_SECS: f64 = 8.0;
/// A download younger than this still counts as fresh.
pub const FRESH_DOWNLOAD_SECS: f64 = 7.0 * 86_400.0;

/// What the program's learned habits say about this destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Habit {
    /// No trained profile yet.
    #[default]
    Untrained,
    /// A network (AS) and country it already uses.
    KnownNetwork,
    /// A network or country it has never used.
    NewNetwork,
}

/// Where the address came from (DNS-Client telemetry), from this program's view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsFact {
    /// Not applicable (inbound, local).
    NotApplicable,
    /// No DNS telemetry on this machine / session.
    NoTelemetry,
    /// This program looked the name up itself.
    SelfResolved(String),
    /// Resolved (as `host`), but Windows didn't say by whom.
    UnknownResolver(String),
    /// A different program resolved it.
    OtherResolved(String),
    /// No lookup returned this address.
    Unresolved,
    /// Telemetry is on, but the lookup (if any) happened before
    /// ThoughtSlayer was watching — unknowable, so neither for nor against.
    NotYetWatched,
}

/// Mark-of-the-Web facts for the program's file (D1).
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadFact {
    /// Host part of the download URL ("" = unknown).
    pub host:     String,
    /// Seconds since the file was created, if known.
    pub age_secs: Option<f64>,
}

/// Everything `assess` needs about one connection.
#[derive(Debug, Clone)]
pub struct EvidenceInput {
    pub classification: Classification,
    /// Your manual mark decided the verdict.
    pub manual:         Option<Classification>,
    /// Blocklist / ASN-DROP / IOC verdict, with its reason.
    pub intel:          Option<String>,
    pub local_peer:     bool,
    pub inbound:        bool,
    /// Owned by Windows itself (System / System Idle), not a program.
    pub system_owned:   bool,
    pub udp:            bool,
    pub has_path:       bool,
    pub signed:         bool,
    pub sig_pending:    bool,
    pub signer:         String,
    pub class:          PathClass,
    pub standing:       Standing,
    /// The name has an established identity and this is it.
    pub established:    bool,
    /// When this is an impostor: how the real program usually looks.
    pub usual:          Option<String>,
    pub dns:            DnsFact,
    pub habit:          Habit,
    /// Short network label for text ("AS15169 Google", "NL").
    pub network:        String,
    pub download:       Option<DownloadFact>,
    /// MOTW not read yet (file verdict pending).
    pub download_pending: bool,
    /// Tag of a detection that named this program / pid this session.
    pub flagged:        Option<&'static str>,
    /// Your FRIEND mark is contradicted by a later threat-list hit (C7).
    pub contested:      Option<String>,
    /// Seconds since the connection was first seen.
    pub age_secs:       f64,
    /// Extra facts the caller knows (e.g. a trusted-by-name program whose
    /// copy doesn't match the one you trusted).
    pub extra:          Vec<Factor>,
    /// Were you using the program when it connected? (C6)
    pub intent:         crate::core::intent::Intent,
    /// The program's name, for plain sentences ("you were using chrome.exe").
    pub program:        String,
    /// What kind of network the address belongs to (C5), if known.
    pub infra:          Option<crate::core::infra::Infra>,
    /// The network belongs to the program's own publisher (C4): its owner.
    pub affinity:       Option<String>,
}

impl Default for EvidenceInput {
    fn default() -> Self {
        Self {
            classification: Classification::Unknown, manual: None, intel: None,
            local_peer: false, inbound: false, system_owned: false, udp: false, has_path: false,
            signed: false, sig_pending: false, signer: String::new(),
            class: PathClass::Unknown, standing: Standing::Unseen, established: false,
            usual: None, dns: DnsFact::NotApplicable, habit: Habit::Untrained,
            network: String::new(), download: None, download_pending: false,
            flagged: None, contested: None, age_secs: 0.0, extra: Vec::new(),
            intent: crate::core::intent::Intent::Unknown, program: String::new(), infra: None,
            affinity: None,
        }
    }
}

/// One weighed fact.
#[derive(Debug, Clone, PartialEq)]
pub struct Factor {
    /// Positive = explains the connection; negative = counts against it.
    pub weight: i16,
    pub text:   String,
}

/// The ledger for one connection.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Evidence {
    /// Sum of weights, clamped to −100..=100.
    pub score:      i16,
    /// 0–100: how many independent facts back the score, and how strongly.
    pub confidence: u8,
    /// Sorted by |weight|, strongest first.
    pub factors:    Vec<Factor>,
    /// Earned: every fact explains this UNKNOWN connection (see module docs).
    pub routine:    bool,
    /// No fact is still on its way (signature, MOTW, DNS lookup).
    pub settled:    bool,
    /// `assess` has run at least once.
    pub assessed:   bool,
}

impl Evidence {
    /// The strongest `n` factors.
    pub fn top(&self, n: usize) -> &[Factor] {
        &self.factors[..self.factors.len().min(n)]
    }

    /// "signed by Google LLC; looked up www.google.com itself; …"
    pub fn summary(&self, n: usize) -> String {
        self.top(n).iter().map(|f| f.text.as_str()).collect::<Vec<_>>().join("; ")
    }

}

/// Weight of an executable's location.
pub fn class_weight(c: PathClass) -> i16 {
    match c {
        PathClass::System | PathClass::ProgramFiles | PathClass::WindowsApps => 15,
        PathClass::UserPrograms => 10,
        PathClass::UserAppData | PathClass::ProgramData | PathClass::RootFolder | PathClass::OtherDrive => -5,
        PathClass::UserProfile => -10,
        PathClass::Network => -15,
        PathClass::Temp | PathClass::Downloads => -20,
        PathClass::Unknown => 0,
    }
}

/// "just now" / "10 min ago" / "2 h ago" / "5 days ago".
pub fn age_text(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 90.0 { "just now".into() }
    else if s < 5400.0 { format!("{} min ago", (s / 60.0).round() as u64) }
    else if s < 172_800.0 { format!("{} h ago", (s / 3600.0).round() as u64) }
    else { format!("{} days ago", (s / 86_400.0).round() as u64) }
}

/// Weigh every known fact about one connection.
pub fn assess(i: &EvidenceInput) -> Evidence {
    let mut f: Vec<Factor> = Vec::new();
    let mut push = |w: i16, t: String| f.push(Factor { weight: w, text: t });
    let mut settled = true;

    if i.udp {
        push(0, "UDP endpoint \u{2014} no single remote peer to judge".into());
        return finish(f, true, false);
    }
    if i.local_peer {
        push(0, "a device on your own network (or this computer)".into());
        if let Some(m) = i.manual { push(if m == Classification::Foe { -100 } else { 100 }, format!("your mark: {}", m)); }
        return finish(f, true, false);
    }

    // Hard facts first: your mark, threat lists.
    if let Some(m) = i.manual {
        match m {
            Classification::Friend => push(100, "your mark: FRIEND".into()),
            Classification::Foe => push(-100, "your mark: FOE".into()),
            Classification::Unknown => {}
        }
    }
    if let Some(r) = &i.intel { push(-100, format!("on a threat list ({})", r)); }
    if let Some(c) = &i.contested { push(-30, format!("your FRIEND mark is contested: {}", c)); }

    // Who the program is.
    if i.system_owned {
        push(0, "held by Windows itself (System keeps a connection briefly after its program lets go)".into());
    } else if !i.has_path {
        push(-5, "the program's file isn't visible (Administrator needed to see it)".into());
    } else if i.sig_pending {
        push(0, "signature: still being checked".into());
        settled = false;
    } else if i.signed {
        let who = if i.signer.trim().is_empty() { "a verified publisher".to_string() } else { i.signer.trim().to_string() };
        push(25, format!("signed by {}", who));
    } else {
        push(-20, "not signed by any publisher".into());
    }
    if i.has_path {
        let w = class_weight(i.class);
        if i.class != PathClass::Unknown { push(w, format!("runs from {}", i.class.label())); }
    }
    match i.standing {
        Standing::Impostor => push(-60, match &i.usual {
            Some(u) => format!("looks like an impostor: this program is usually {}", u),
            None => "looks like an impostor of a program seen before".into(),
        }),
        Standing::Usual if i.established => push(10, "the same program as always".into()),
        Standing::Usual => push(-5, "a program ThoughtSlayer is only just getting to know".into()),
        Standing::Unseen => {
            if i.has_path && !i.sig_pending { push(-5, "a program ThoughtSlayer hasn't seen before".into()); }
        }
    }

    // Where the address came from.
    if i.inbound {
        push(-5, "incoming: the other side dialled in".into());
    } else {
        match &i.dns {
            DnsFact::SelfResolved(h) => push(20, format!("it looked up {} itself", h)),
            DnsFact::UnknownResolver(h) => push(10, format!("the address belongs to {}", h)),
            DnsFact::OtherResolved(n) => push(-5, format!("{} looked this address up, not this program", n)),
            DnsFact::Unresolved if i.age_secs < DNS_SETTLE_SECS => {
                push(0, "name lookup: still checking".into());
                settled = false;
            }
            DnsFact::Unresolved => push(-25, "no name lookup returned this address (dialled by raw address)".into()),
            DnsFact::NoTelemetry => push(0, "name lookups aren't visible (DNS telemetry unavailable)".into()),
            DnsFact::NotYetWatched => push(0, "its name lookup (if any) happened before ThoughtSlayer started watching".into()),
            DnsFact::NotApplicable => {}
        }
    }

    // What its habits say.
    let net = if i.network.trim().is_empty() { "this network".to_string() } else { i.network.trim().to_string() };
    match i.habit {
        Habit::KnownNetwork => push(15, format!("{} is part of its usual habits", net)),
        Habit::NewNetwork => push(-10, format!("{} is new for this program", net)),
        Habit::Untrained => push(0, "still learning this program's habits".into()),
    }

    // Where the file came from.
    if i.download_pending {
        settled = false;
    } else if let Some(d) = &i.download {
        let from = if d.host.is_empty() { "the internet".to_string() } else { d.host.clone() };
        let fresh = d.age_secs.map_or(true, |a| a < FRESH_DOWNLOAD_SECS);
        let when = d.age_secs.map(age_text).unwrap_or_default();
        let w = match (fresh, i.signed && !i.sig_pending) {
            (true, false) => -20,
            (true, true) => -10,
            (false, _) => -5,
        };
        push(w, if when.is_empty() { format!("downloaded from {}", from) } else { format!("downloaded from {} {}", from, when) });
    }

    // The publisher's own network (C4).
    if let Some(org) = &i.affinity {
        if i.signed && !i.sig_pending {
            push(15, format!("{} runs this network \u{2014} the program's own publisher", org));
        }
    }

    // What kind of network (C5). Only an unsigned program is held to it:
    // rented servers host a lot of malware control, and a home connection
    // is how proxyware and hijacked routers look — but calls, games,
    // browsers and peer-to-peer apps talk to homes all day.
    {
        use crate::core::infra::{peer_to_peer_program, Infra};
        let unsigned = i.has_path && !i.signed && !i.sig_pending;
        match i.infra {
            Some(Infra::Hosting) if unsigned =>
                push(-10, format!("an unsigned program talking to {}", Infra::Hosting.plain())),
            Some(Infra::Home) | Some(Infra::Mobile) if !i.inbound => {
                let what = i.infra.map(|t| t.plain()).unwrap_or_default();
                if peer_to_peer_program(&i.program) {
                    push(0, format!("{} (normal for calls, games and peer-to-peer)", what));
                } else if unsigned {
                    push(-20, format!("{} \u{2014} unusual for a program like this (proxyware and hijacked routers look like this)", what));
                } else {
                    push(-5, format!("{} \u{2014} unusual for most programs", what));
                }
            }
            Some(Infra::Vpn) => push(0, format!("the address belongs to {}", Infra::Vpn.plain())),
            _ => {}
        }
    }

    // Who asked for it (C6). Acting on its own is normal for updaters and
    // sync, so it is a stated fact, not a mark against.
    let prog = if i.program.trim().is_empty() { "the program".to_string() } else { i.program.trim().to_string() };
    match i.intent {
        crate::core::intent::Intent::UserDriven if !i.inbound => push(10, format!("you were using {} when it connected", prog)),
        crate::core::intent::Intent::Autonomous if !i.inbound => push(0, format!("{} connected on its own \u{2014} you weren't using it just then", prog)),
        _ => {}
    }

    if let Some(tag) = i.flagged { push(-40, format!("named in a {} detection", tag)); }
    for x in &i.extra { push(x.weight, x.text.clone()); }

    // ROUTINE: every fact explains it.
    let fresh_download = i.download.as_ref().map_or(false, |d| d.age_secs.map_or(true, |a| a < FRESH_DOWNLOAD_SECS));
    let destination_explained = matches!(i.dns, DnsFact::SelfResolved(_) | DnsFact::UnknownResolver(_))
        || i.habit == Habit::KnownNetwork;
    let routine = settled
        && i.classification == Classification::Unknown
        && i.manual.is_none() && i.intel.is_none() && i.contested.is_none()
        && !i.inbound
        && i.has_path && i.signed && !i.sig_pending
        && !i.class.staging() && !matches!(i.class, PathClass::Network | PathClass::Unknown)
        && i.standing == Standing::Usual
        && destination_explained
        && !fresh_download
        && i.flagged.is_none();

    finish(f, settled, routine)
}

fn finish(mut f: Vec<Factor>, settled: bool, routine: bool) -> Evidence {
    // Stable: equal weights keep their gathering order.
    f.sort_by(|a, b| b.weight.abs().cmp(&a.weight.abs()));
    let score = f.iter().map(|x| x.weight as i32).sum::<i32>().clamp(-100, 100) as i16;
    let n = f.iter().filter(|x| x.weight != 0).count() as u32;
    let confidence = (20 + 12 * n + score.unsigned_abs() as u32 / 2).min(100) as u8;
    Evidence { score, confidence, factors: f, routine, settled, assessed: true }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A fully explained connection: signed browser, installed, usual self,
    /// resolved its own name, usual network.
    fn good() -> EvidenceInput {
        EvidenceInput {
            has_path: true, signed: true, signer: "Google LLC".into(),
            class: PathClass::ProgramFiles, standing: Standing::Usual, established: true,
            dns: DnsFact::SelfResolved("www.google.com".into()), habit: Habit::KnownNetwork,
            network: "AS15169 Google".into(), age_secs: 30.0,
            ..Default::default()
        }
    }

    #[test]
    fn the_publishers_own_network_explains_a_connection() {
        let base = assess(&good()).score;
        let mut i = good();
        i.affinity = Some("Google LLC".into());
        let e = assess(&i);
        assert_eq!(e.score, (base + 15).min(100));
        assert!(e.factors.iter().any(|f| f.weight == 15 && f.text.starts_with("Google LLC runs this network")));
        // Only a verified signature can claim it.
        i.signed = false;
        assert!(!assess(&i).factors.iter().any(|f| f.text.contains("runs this network")));
    }

    #[test]
    fn network_kind_only_counts_against_unsigned_programs() {
        use crate::core::infra::Infra;
        let base = assess(&good()).score;
        let mut i = good();
        i.program = "updater.exe".into();
        // Signed: a rented server says nothing; a home connection is a small note.
        i.infra = Some(Infra::Hosting);
        assert_eq!(assess(&i).score, base);
        i.infra = Some(Infra::Home);
        assert_eq!(assess(&i).score, base - 5);
        assert!(assess(&i).routine, "never breaks ROUTINE on its own");
        // Unsigned: both count.
        let mut u = good();
        u.program = "tool.exe".into();
        u.signed = false;
        let ub = assess(&u).score;
        u.infra = Some(Infra::Hosting);
        assert_eq!(assess(&u).score, ub - 10);
        u.infra = Some(Infra::Home);
        assert_eq!(assess(&u).score, ub - 20);
        // Calls, games, browsers and P2P talk to homes all day: neutral note.
        u.program = "Discord.exe".into();
        assert_eq!(assess(&u).score, ub);
        assert!(assess(&u).factors.iter().any(|f| f.weight == 0 && f.text.contains("peer-to-peer")));
        // Clouds and CDNs add nothing.
        u.infra = Some(Infra::Cdn);
        assert_eq!(assess(&u).factors.len(), assess(&EvidenceInput { infra: None, ..u.clone() }).factors.len());
    }

    #[test]
    fn who_asked_for_it_is_a_stated_fact() {
        use crate::core::intent::Intent;
        let base = assess(&good());
        let mut i = good();
        i.program = "chrome.exe".into();
        i.intent = Intent::UserDriven;
        let e = assess(&i);
        assert_eq!(e.score, (base.score + 10).min(100));
        assert!(e.factors.iter().any(|f| f.weight == 10 && f.text == "you were using chrome.exe when it connected"));
        // Acting on its own is normal (updaters, sync): stated, never held against it.
        i.intent = Intent::Autonomous;
        let e = assess(&i);
        assert_eq!(e.score, base.score);
        assert!(e.routine, "still ROUTINE");
        assert!(e.factors.iter().any(|f| f.weight == 0 && f.text.contains("on its own")));
        // Incoming connections weren't started by the program at all.
        i.inbound = true;
        assert!(!assess(&i).factors.iter().any(|f| f.text.contains("on its own")));
        // Before the sampler could see: nothing claimed.
        let mut i = good();
        i.intent = Intent::Unknown;
        assert_eq!(assess(&i).factors.len(), base.factors.len());
    }

    #[test]
    fn a_fully_explained_connection_is_routine_with_its_reasons() {
        let e = assess(&good());
        assert!(e.routine && e.settled && e.assessed);
        assert!(e.score > 60, "score {}", e.score);
        assert!(e.confidence >= 80);
        assert_eq!(e.factors[0].text, "signed by Google LLC", "strongest first");
        assert!(e.summary(3).contains("looked up www.google.com itself"));
    }

    #[test]
    fn each_missing_fact_blocks_routine() {
        let cases: Vec<(&str, Box<dyn Fn(&mut EvidenceInput)>)> = vec![
            ("unsigned", Box::new(|i| i.signed = false)),
            ("pending signature", Box::new(|i| i.sig_pending = true)),
            ("temp folder", Box::new(|i| i.class = PathClass::Temp)),
            ("downloads", Box::new(|i| i.class = PathClass::Downloads)),
            ("impostor", Box::new(|i| i.standing = Standing::Impostor)),
            ("never observed", Box::new(|i| i.standing = Standing::Unseen)),
            ("raw address", Box::new(|i| { i.dns = DnsFact::Unresolved; i.habit = Habit::NewNetwork; })),
            ("other resolver + new network", Box::new(|i| { i.dns = DnsFact::OtherResolved("x.exe".into()); i.habit = Habit::NewNetwork; })),
            ("fresh download", Box::new(|i| i.download = Some(DownloadFact { host: "x.io".into(), age_secs: Some(600.0) }))),
            ("download unknown yet", Box::new(|i| i.download_pending = true)),
            ("flagged", Box::new(|i| i.flagged = Some("ANOMALY"))),
            ("contested", Box::new(|i| i.contested = Some("on list X".into()))),
            ("inbound", Box::new(|i| i.inbound = true)),
            ("no path", Box::new(|i| i.has_path = false)),
            ("foe", Box::new(|i| i.classification = Classification::Foe)),
            ("friend", Box::new(|i| i.classification = Classification::Friend)),
        ];
        for (what, change) in cases {
            let mut i = good();
            change(&mut i);
            assert!(!assess(&i).routine, "{what} must block ROUTINE");
        }
    }

    #[test]
    fn learned_habits_explain_a_doh_browser_and_old_downloads_dont_count() {
        let mut i = good();
        i.dns = DnsFact::Unresolved; // secure-DNS browser: DNS-Client never sees it
        i.age_secs = 60.0;
        let e = assess(&i);
        assert!(e.routine, "its usual network explains it");
        assert!(e.factors.iter().any(|f| f.weight == -25), "the raw-address fact is still shown");
        i.download = Some(DownloadFact { host: "dl.google.com".into(), age_secs: Some(FRESH_DOWNLOAD_SECS * 3.0) });
        assert!(assess(&i).routine, "a download from months ago is history, not news");
    }

    #[test]
    fn a_missing_lookup_waits_before_counting_against() {
        let mut i = good();
        i.dns = DnsFact::Unresolved;
        i.habit = Habit::NewNetwork;
        i.age_secs = 2.0;
        let e = assess(&i);
        assert!(!e.settled && !e.routine);
        assert!(!e.factors.iter().any(|f| f.weight == -25));
        i.age_secs = DNS_SETTLE_SECS + 1.0;
        let e = assess(&i);
        assert!(e.settled);
        assert!(e.factors.iter().any(|f| f.weight == -25));
    }

    #[test]
    fn a_suspicious_program_scores_low_with_many_reasons() {
        let i = EvidenceInput {
            has_path: true, signed: false, class: PathClass::Temp, standing: Standing::Impostor,
            usual: Some("signed by Google LLC, in Program Files".into()),
            dns: DnsFact::Unresolved, habit: Habit::Untrained, age_secs: 60.0,
            download: Some(DownloadFact { host: "files.example".into(), age_secs: Some(120.0) }),
            ..Default::default()
        };
        let e = assess(&i);
        assert_eq!(e.score, -100);
        assert!(e.confidence >= 90);
        assert!(e.factors[0].text.starts_with("looks like an impostor"), "{:?}", e.factors[0]);
        assert!(e.summary(6).contains("downloaded from files.example 2 min ago"));
    }

    #[test]
    fn hard_facts_and_local_peers() {
        let mut i = good();
        i.classification = Classification::Friend;
        i.manual = Some(Classification::Friend);
        let e = assess(&i);
        assert!(!e.routine && e.score == 100);
        let mut i = good();
        i.intel = Some("firehol_level1".into());
        i.classification = Classification::Foe;
        assert!(assess(&i).factors.iter().any(|f| f.weight == -100));
        let lan = assess(&EvidenceInput { local_peer: true, ..Default::default() });
        assert!(lan.settled && !lan.routine && lan.factors.len() == 1);
        let udp = assess(&EvidenceInput { udp: true, ..Default::default() });
        assert!(udp.settled && !udp.routine);
    }

    #[test]
    fn age_text_reads_naturally() {
        assert_eq!(age_text(30.0), "just now");
        assert_eq!(age_text(600.0), "10 min ago");
        assert_eq!(age_text(7200.0), "2 h ago");
        assert_eq!(age_text(5.0 * 86_400.0), "5 days ago");
    }
}
