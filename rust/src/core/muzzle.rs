//! "Who is muzzling security software?" (INTELLIGENCE_BATCH5_PLAN I-3,
//! ATT&CK T1562.004).
//!
//! Tools such as EDRSilencer leave a security product running and add a
//! Windows filter that cuts it off from the network: it looks healthy and can
//! report nothing. This reads the filters that block a program from
//! connecting out, and names any that target a security product or
//! ThoughtSlayer itself. Read-only: nothing is added or removed.
//!
//! Needs Administrator. A block that names no program (by account, address or
//! port only) is not seen here.

use std::collections::HashSet;
use std::sync::mpsc::{self, Receiver};
use std::time::Duration;

use crate::core::wfp::{Maker, ProgramFilter};

/// How often the filters are read.
const EVERY: Duration = Duration::from_secs(120);

/// Security programs by file name. A name is enough here: what is reported is
/// that something is blocked, and a look-alike being blocked harms nobody.
const PRODUCTS: &[(&str, &str)] = &[
    ("msmpeng.exe", "Microsoft Defender"), ("mpdefendercoreservice.exe", "Microsoft Defender"),
    ("mpcmdrun.exe", "Microsoft Defender"), ("nissrv.exe", "Microsoft Defender"),
    ("mssense.exe", "Defender for Endpoint"), ("sensecncproxy.exe", "Defender for Endpoint"),
    ("senseir.exe", "Defender for Endpoint"), ("sensendr.exe", "Defender for Endpoint"),
    ("sensesampleuploader.exe", "Defender for Endpoint"), ("smartscreen.exe", "Windows SmartScreen"),
    ("sysmon.exe", "Sysmon"), ("sysmon64.exe", "Sysmon"),
    ("csfalconservice.exe", "CrowdStrike"), ("csfalconcontainer.exe", "CrowdStrike"),
    ("sentinelagent.exe", "SentinelOne"), ("sentinelservicehost.exe", "SentinelOne"),
    ("sentinelstaticengine.exe", "SentinelOne"),
    ("repmgr.exe", "Carbon Black"), ("repux.exe", "Carbon Black"), ("cylancesvc.exe", "Cylance"),
    ("elastic-agent.exe", "Elastic"), ("elastic-endpoint.exe", "Elastic"),
    ("winlogbeat.exe", "Elastic"), ("filebeat.exe", "Elastic"),
    ("mcsagent.exe", "Sophos"), ("sophosfilescanner.exe", "Sophos"), ("sophosntpservice.exe", "Sophos"),
    ("ekrn.exe", "ESET"), ("avp.exe", "Kaspersky"),
    ("bdservicehost.exe", "Bitdefender"), ("bdagent.exe", "Bitdefender"),
    ("mbamservice.exe", "Malwarebytes"), ("avastsvc.exe", "Avast"), ("aswidsagent.exe", "Avast"),
    ("avgsvc.exe", "AVG"), ("avgidsagent.exe", "AVG"),
    ("nortonsecurity.exe", "Norton"), ("nortonsvc.exe", "Norton"),
    ("mcshield.exe", "McAfee / Trellix"), ("mfemms.exe", "McAfee / Trellix"), ("xagt.exe", "Trellix"),
    ("tmbmsrv.exe", "Trend Micro"), ("ntrtscan.exe", "Trend Micro"), ("coreserviceshell.exe", "Trend Micro"),
    ("cyserver.exe", "Cortex XDR"), ("cytray.exe", "Cortex XDR"),
    ("wrsa.exe", "Webroot"), ("qualysagent.exe", "Qualys"), ("taniumclient.exe", "Tanium"),
    ("minionhost.exe", "Cybereason"), ("activeconsole.exe", "Cybereason"),
    ("thoughtslayer.exe", "ThoughtSlayer"),
];

fn file_of(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_ascii_lowercase()
}

/// The security product `path` belongs to. `also` adds names (this app's own
/// file, however it is named).
pub fn product_of(path: &str, also: &[String]) -> Option<&'static str> {
    let file = file_of(path);
    if also.iter().any(|a| a.eq_ignore_ascii_case(&file)) { return Some("ThoughtSlayer"); }
    PRODUCTS.iter().find(|(exe, _)| *exe == file).map(|(_, product)| *product)
}

/// A security program cut off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Muzzle {
    pub program: String,
    pub product: &'static str,
    /// As the filtering engine holds it.
    pub path:    String,
    /// The filter's own name (whoever wrote it).
    pub filter:  String,
    pub maker:   Maker,
    /// Only some of its connections (other conditions narrow the filter).
    pub partly:  bool,
    /// Stays after a restart.
    pub lasting: bool,
}

impl Muzzle {
    /// An ordinary Windows Firewall rule is weighed a little lower: a person
    /// may have made it. Anything that wrote a filter itself is not ordinary.
    pub fn severity(&self) -> u8 {
        if self.maker == Maker::WindowsFirewall { 75 } else { 85 }
    }

    /// The alert line.
    pub fn detail(&self) -> String {
        let by = match &self.maker {
            Maker::WindowsFirewall => "a Windows Firewall rule".to_string(),
            Maker::ServiceHardening => "a filter filed under Windows Service Hardening".to_string(),
            Maker::Named(n) => format!("a filter added by \"{}\"", clip(n)),
            Maker::Unnamed => "a filter that doesn't say who added it".to_string(),
        };
        let what = if self.partly { "from some of its connections" } else { "from connecting out" };
        let how_long = if self.lasting { "" } else { " (until a restart)" };
        format!("MUZZLED: {} ({}) is blocked {} by {}, named \"{}\"{}", self.program, self.product, what, by, clip(&self.filter), how_long)
    }
}

/// A name written by whoever made the filter: kept short and on one line.
fn clip(s: &str) -> String {
    let one_line: String = s.chars().map(|c| if c.is_control() { ' ' } else { c }).take(60).collect();
    one_line.trim().to_string()
}

/// The filters that cut a security program off, one per program and filter.
pub fn judge(filters: &[ProgramFilter], also: &[String]) -> Vec<Muzzle> {
    let mut out: Vec<Muzzle> = Vec::new();
    for f in filters {
        // Ours are the user's or the app's own choice; inbound blocks don't
        // stop a product reporting or updating (Windows adds one itself when a
        // firewall prompt is declined).
        if f.ours || !f.outbound { continue; }
        // Service hardening limits one service's own account: Windows' work.
        if f.maker == Maker::ServiceHardening && f.account { continue; }
        let Some(product) = product_of(&f.app, also) else { continue };
        let program = file_of(&f.app);
        if out.iter().any(|m| m.path.eq_ignore_ascii_case(&f.app) && m.filter == f.name && m.maker == f.maker) { continue; }
        out.push(Muzzle { program, product, path: f.app.clone(), filter: f.name.clone(), maker: f.maker.clone(),
                          partly: f.narrowed, lasting: f.lasting });
    }
    out
}

/// Which of `now` weren't there at the last reading (so a filter removed and
/// put back is said again), updating `before`.
fn newly(before: &mut HashSet<(String, String)>, now: Vec<Muzzle>) -> Vec<Muzzle> {
    let key = |m: &Muzzle| (m.path.to_lowercase(), m.filter.clone());
    let fresh: Vec<Muzzle> = now.iter().filter(|m| !before.contains(&key(m))).cloned().collect();
    *before = now.iter().map(key).collect();
    fresh
}

/// Reads the filters off the UI thread, at start and every two minutes.
pub struct MuzzleWatch {
    rx: Option<Receiver<Muzzle>>,
}

impl MuzzleWatch {
    pub fn spawn() -> Self {
        let (tx, rx) = mpsc::channel();
        let ok = std::thread::Builder::new().name("muzzle-watch".into()).spawn(move || {
            let own: Vec<String> = std::env::current_exe().ok()
                .map(|p| file_of(&p.to_string_lossy())).into_iter().collect();
            let mut before = HashSet::new();
            loop {
                // Not readable (no Administrator): nothing to say, try later.
                if let Ok(filters) = crate::core::wfp::program_filters() {
                    let fresh = newly(&mut before, judge(&filters, &own));
                    if !fresh.is_empty() {
                        for m in fresh { if tx.send(m).is_err() { return; } }
                        crate::utils::wake::wake();
                    }
                }
                std::thread::sleep(EVERY);
            }
        }).is_ok();
        Self { rx: ok.then_some(rx) }
    }

    pub fn drain(&self) -> Vec<Muzzle> {
        self.rx.as_ref().map_or_else(Vec::new, |r| r.try_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEFENDER: &str = r"\device\harddiskvolume3\programdata\microsoft\windows defender\platform\4.0\msmpeng.exe";

    fn filter(app: &str) -> ProgramFilter {
        ProgramFilter { app: app.into(), name: "Custom Outbound Filter".into(), maker: Maker::Unnamed, ours: false,
                        outbound: true, narrowed: false, account: false, lasting: true }
    }

    #[test]
    fn a_blocked_security_product_is_named() {
        let got = judge(&[filter(DEFENDER)], &[]);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].program.as_str(), got[0].product, got[0].severity()), ("msmpeng.exe", "Microsoft Defender", 85));
        let line = got[0].detail();
        assert!(line.starts_with("MUZZLED: msmpeng.exe (Microsoft Defender)") && line.contains("Custom Outbound Filter"), "{line}");
        // The same filter on IPv4 and IPv6 is one finding.
        assert_eq!(judge(&[filter(DEFENDER), filter(DEFENDER)], &[]).len(), 1);
    }

    #[test]
    fn this_app_is_watched_under_whatever_name_it_runs() {
        let got = judge(&[filter(r"\device\harddiskvolume3\x\sentry.exe")], &["Sentry.exe".to_string()]);
        assert_eq!(got.first().map(|m| m.product), Some("ThoughtSlayer"));
        assert_eq!(product_of(r"c:\x\thoughtslayer.exe", &[]), Some("ThoughtSlayer"));
    }

    #[test]
    fn ours_inbound_service_hardening_and_ordinary_programs_stay_quiet() {
        let quiet = [
            ProgramFilter { ours: true, ..filter(DEFENDER) },
            ProgramFilter { outbound: false, ..filter(DEFENDER) },
            ProgramFilter { maker: Maker::ServiceHardening, account: true, narrowed: true, ..filter(DEFENDER) },
            filter(r"\device\harddiskvolume3\program files\game\game.exe"),
        ];
        assert!(judge(&quiet, &[]).is_empty());
        // Naming the hardening provider alone excuses nothing.
        let posing = ProgramFilter { maker: Maker::ServiceHardening, ..filter(DEFENDER) };
        assert_eq!(judge(&[posing], &[]).len(), 1);
    }

    #[test]
    fn a_firewall_rule_a_narrowed_and_a_temporary_block_say_so() {
        let f = ProgramFilter { maker: Maker::WindowsFirewall, narrowed: true, lasting: false,
                                name: "a\r\nrule".into(), ..filter(DEFENDER) };
        let m = judge(&[f], &[]).remove(0);
        assert_eq!(m.severity(), 75);
        let line = m.detail();
        assert!(line.contains("some of its connections") && line.contains("Windows Firewall rule") && line.contains("until a restart"), "{line}");
        assert!(!line.contains('\n') && !line.contains('\r'), "a filter's name can't break the line: {line}");
    }

    #[test]
    fn a_finding_is_said_once_until_it_goes_and_comes_back() {
        let mut before = HashSet::new();
        let found = || judge(&[filter(DEFENDER)], &[]);
        assert_eq!(newly(&mut before, found()).len(), 1);
        assert!(newly(&mut before, found()).is_empty());
        assert!(newly(&mut before, Vec::new()).is_empty());
        assert_eq!(newly(&mut before, found()).len(), 1);
    }
}
