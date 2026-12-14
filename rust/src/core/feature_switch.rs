//! Turning a door's Windows feature off — the strong EXPOSURE fix.
//!
//! The firewall close (`door_fix`) keeps other computers out while the
//! feature keeps running. This goes one step further: the service that holds
//! the door is stopped and set to Disabled, or — for Remote Desktop —
//! Windows' own on/off switch is flipped, exactly as Settings does. The door
//! is then gone, not just blocked.
//!
//! Rules that keep it safe for everyone:
//! * only known features, or a single third-party service (installed outside
//!   Windows' own folder) holding the door — never a service Windows needs
//!   (`NEVER`), never a shared svchost group it can't tell apart;
//! * the exact prior setting (start type, running or not, the RDP value) is
//!   read first and kept, so undo puts back precisely what was there;
//! * all or nothing: if one step fails, the steps already done are undone;
//! * Windows' own tools (`sc.exe`, `net.exe`, `reg.exe`), on a background
//!   thread; Administrator required; asked first by the app.

use serde::{Deserialize, Serialize};

use crate::core::door_fix::Target;
use crate::utils::proc::quiet_command;

/// One thing that gets switched.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Switch {
    Service { name: String, display: String },
    /// `fDenyTSConnections` — the Settings → Remote Desktop switch.
    RemoteDesktop,
}

/// A feature a door belongs to, and how to switch it off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feature {
    /// "the Server service (file and printer sharing)".
    pub label:    String,
    pub switches: Vec<Switch>,
}

/// A service's start type, as `sc` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Start { Auto, DelayedAuto, Demand, Disabled }

impl Start {
    fn sc_arg(self) -> &'static str {
        match self { Start::Auto => "auto", Start::DelayedAuto => "delayed-auto", Start::Demand => "demand", Start::Disabled => "disabled" }
    }
}

/// What a switch was set to before it was turned off (for an exact undo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Prior {
    /// `dependents`: services that depended on it and were running — `net
    /// stop /y` stops them too, so undo starts them again.
    Service { name: String, start: Start, running: bool, #[serde(default)] dependents: Vec<String> },
    /// The value before (None = it wasn't set).
    RemoteDesktop { deny: Option<u32> },
}

/// Services Windows needs: never offered, whatever door they hold.
const NEVER: &[&str] = &[
    "rpcss", "rpceptmapper", "dcomlaunch", "lsm", "samss", "eventlog", "schedule", "cryptsvc", "winmgmt",
    "dhcp", "dnscache", "nlasvc", "nsi", "bfe", "mpssvc", "windefend", "wscsvc", "plugplay", "power",
    "profsvc", "usermanager", "brokerinfrastructure", "systemeventsbroker", "timebrokersvc",
    "coremessagingregistrar", "gpsvc", "lanmanworkstation", "iphlpsvc", "netprofm", "wlansvc", "dot3svc",
    "audiosrv", "audioendpointbuilder", "termservice", "keyiso", "vaultsvc", "wuauserv", "bits", "sense",
    "wdnissvc", "sgrmbroker", "appinfo", "seclogon", "sysmain", "themes", "wpnservice", "eventsystem",
];

const TS_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server";

fn svc(name: &str, display: &str) -> Switch { Switch::Service { name: name.into(), display: display.into() } }

/// The feature behind a door, if it can be switched off safely.
/// `holder_path` is the program holding the door; `holder_services` the
/// Windows services running in it (name, display name).
pub fn for_door(target: &Target, holder_path: &str, holder_services: &[(String, String)]) -> Option<Feature> {
    let f = |label: &str, switches: Vec<Switch>| Some(Feature { label: label.into(), switches });
    match target.key.as_str() {
        "smb" => f("the Server service (file and printer sharing)", vec![svc("LanmanServer", "Server")]),
        "rdp" => f("Remote Desktop (Windows' own switch)", vec![Switch::RemoteDesktop]),
        "winrm" => f("Windows Remote Management (WinRM)", vec![svc("WinRM", "Windows Remote Management (WS-Management)")]),
        "discovery" => f("device discovery (SSDP, UPnP, Function Discovery publishing)", vec![
            svc("SSDPSRV", "SSDP Discovery"), svc("upnphost", "UPnP Device Host"),
            svc("FDResPub", "Function Discovery Resource Publication")]),
        "ssh" => f("the OpenSSH server", vec![svc("sshd", "OpenSSH SSH Server")]),
        "telnet" => f("the Telnet server", vec![svc("TlntSvr", "Telnet")]),
        "ftp" => f("the FTP server", vec![svc("ftpsvc", "Microsoft FTP Service")]),
        // RPC is Windows itself.
        "rpc" => None,
        // Anything else: one third-party service holding the door.
        _ => {
            let [(name, display)] = holder_services else { return None };
            if NEVER.contains(&name.to_ascii_lowercase().as_str()) || in_windows_dir(holder_path) { return None; }
            let shown = if display.trim().is_empty() { name.as_str() } else { display.as_str() };
            f(&format!("the {} service", shown), vec![svc(name, shown)])
        }
    }
}

fn in_windows_dir(path: &str) -> bool {
    let p = path.to_ascii_lowercase().replace('/', "\\");
    if p.is_empty() { return true; } // unknown holder: don't guess
    let win = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()).to_ascii_lowercase();
    p.starts_with(&format!("{}\\", win.trim_end_matches('\\')))
}

// ── Reading Windows' own tools (pure parsers) ──────────────────────

/// `sc qc <name>` → the start type ("START_TYPE : 2 AUTO_START (DELAYED)").
pub fn parse_start(sc_qc: &str) -> Option<Start> {
    let line = sc_qc.lines().find(|l| l.trim_start().starts_with("START_TYPE"))?;
    let v = line.split_once(':')?.1.trim();
    let code: u32 = v.split_whitespace().next()?.parse().ok()?;
    Some(match code {
        2 if v.to_ascii_uppercase().contains("DELAYED") => Start::DelayedAuto,
        2 => Start::Auto,
        3 => Start::Demand,
        4 => Start::Disabled,
        _ => return None, // boot / system drivers: never ours to touch
    })
}

/// `sc query <name>` → running (STATE 4) or starting (2).
pub fn parse_running(sc_query: &str) -> Option<bool> {
    let line = sc_query.lines().find(|l| l.trim_start().starts_with("STATE"))?;
    let code: u32 = line.split_once(':')?.1.split_whitespace().next()?.parse().ok()?;
    Some(matches!(code, 2 | 4))
}

/// `sc enumdepend <name>` → the dependents that are running, in the order
/// they must be started again (Windows lists them in reverse start order).
pub fn parse_running_dependents(sc_enumdepend: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut name: Option<String> = None;
    for l in sc_enumdepend.lines() {
        let t = l.trim_start();
        if let Some(n) = t.strip_prefix("SERVICE_NAME:") { name = Some(n.trim().to_string()); }
        else if t.starts_with("STATE") {
            if let (Some(n), Some(true)) = (name.take(), parse_running(t)) { out.push(n); }
        }
    }
    out.reverse();
    out
}

/// `reg query <key> /v <name>` → the DWORD value.
pub fn parse_reg_dword(reg_query: &str, name: &str) -> Option<u32> {
    let line = reg_query.lines().find(|l| {
        let mut w = l.split_whitespace();
        w.next().map_or(false, |n| n.eq_ignore_ascii_case(name)) && w.next() == Some("REG_DWORD")
    })?;
    let hex = line.split_whitespace().nth(2)?;
    u32::from_str_radix(hex.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

// ── The commands (pure, so the tests can check exactly what runs) ────

type Cmd = (&'static str, Vec<String>);

fn off_cmds(s: &Switch, running: bool) -> Vec<Cmd> {
    match s {
        Switch::Service { name, .. } => {
            let mut v: Vec<Cmd> = vec![("sc", vec!["config".into(), name.clone(), "start=".into(), "disabled".into()])];
            // net stop /y also stops services that depend on it (sc stop refuses).
            if running { v.push(("net", vec!["stop".into(), name.clone(), "/y".into()])); }
            v
        }
        Switch::RemoteDesktop => vec![("reg", vec!["add".into(), TS_KEY.into(), "/v".into(), "fDenyTSConnections".into(),
            "/t".into(), "REG_DWORD".into(), "/d".into(), "1".into(), "/f".into()])],
    }
}

fn restore_cmds(p: &Prior) -> Vec<Cmd> {
    match p {
        Prior::Service { name, start, running, dependents } => {
            let mut v: Vec<Cmd> = vec![("sc", vec!["config".into(), name.clone(), "start=".into(), start.sc_arg().into()])];
            if *running { v.push(("sc", vec!["start".into(), name.clone()])); }
            for d in dependents { v.push(("sc", vec!["start".into(), d.clone()])); }
            v
        }
        Prior::RemoteDesktop { deny: Some(d) } => vec![("reg", vec!["add".into(), TS_KEY.into(), "/v".into(),
            "fDenyTSConnections".into(), "/t".into(), "REG_DWORD".into(), "/d".into(), d.to_string(), "/f".into()])],
        Prior::RemoteDesktop { deny: None } => vec![("reg", vec!["delete".into(), TS_KEY.into(), "/v".into(),
            "fDenyTSConnections".into(), "/f".into()])],
    }
}

fn run(cmd: &Cmd) -> (bool, String) {
    match quiet_command(cmd.0).args(&cmd.1).output() {
        Ok(o) => {
            let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            (o.status.success(), text.trim().to_string())
        }
        Err(e) => (false, e.to_string()),
    }
}

/// Read what a switch is set to now. `Ok(None)` = not installed (skipped).
fn read_prior(s: &Switch) -> Result<Option<Prior>, String> {
    match s {
        Switch::Service { name, .. } => {
            let (ok, qc) = run(&("sc", vec!["qc".into(), name.clone()]));
            if !ok {
                return if qc.contains("1060") { Ok(None) } else { Err(format!("couldn't read {}: {}", name, qc)) };
            }
            let start = parse_start(&qc).ok_or_else(|| format!("couldn't read {}'s start type", name))?;
            let running = service_running(name);
            let dependents = if running {
                // A big buffer (sc's default is small); a failed listing stops
                // the switch rather than leaving an undo that forgets them.
                let (ok, out) = run(&("sc", vec!["enumdepend".into(), name.clone(), "65536".into()]));
                if !ok { return Err(format!("couldn't list what depends on {}: {}", name, out)); }
                parse_running_dependents(&out)
            } else { Vec::new() };
            Ok(Some(Prior::Service { name: name.clone(), start, running, dependents }))
        }
        Switch::RemoteDesktop => {
            let (_, q) = run(&("reg", vec!["query".into(), TS_KEY.into(), "/v".into(), "fDenyTSConnections".into()]));
            Ok(Some(Prior::RemoteDesktop { deny: parse_reg_dword(&q, "fDenyTSConnections") }))
        }
    }
}

fn service_running(name: &str) -> bool {
    parse_running(&run(&("sc", vec!["query".into(), name.to_string()])).1).unwrap_or(false)
}

/// Switch a feature off. Returns the prior settings (for undo) and a note;
/// on any failure, what was already switched is put back and `ok` is false.
///
/// Every part's prior state is read *before* anything changes: stopping one
/// service with `net stop /y` also stops services that depend on it (SSDP →
/// UPnP), and a later part read afterwards would look as if it had been off.
/// Whether to stop a part is decided from its state at that moment.
pub fn turn_off(f: &Feature) -> (bool, Vec<Prior>, String) {
    let mut parts: Vec<(&Switch, Prior)> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for s in &f.switches {
        match read_prior(s) {
            Ok(Some(p)) => parts.push((s, p)),
            Ok(None) => if let Switch::Service { display, .. } = s { skipped.push(display.clone()); },
            Err(e) => return (false, Vec::new(), e),
        }
    }
    let mut priors: Vec<Prior> = Vec::new();
    for (s, prior) in parts {
        let running = match s { Switch::Service { name, .. } => service_running(name), Switch::RemoteDesktop => false };
        priors.push(prior);
        for c in off_cmds(s, running) {
            let (ok, out) = run(&c);
            if !ok {
                let _ = restore(&priors);
                return (false, Vec::new(), format!("{} {} failed: {} \u{2014} everything was put back", c.0, c.1.join(" "), out));
            }
        }
    }
    if priors.is_empty() {
        return (false, Vec::new(), "none of its parts is installed on this PC \u{2014} nothing to turn off".into());
    }
    let mut note = format!("{} turned off", f.label);
    if !skipped.is_empty() { note.push_str(&format!(" (not installed, skipped: {})", skipped.join(", "))); }
    (true, priors, note)
}

/// The commands that put `priors` back, in a safe order: every start type
/// and setting first, then every start — a dependent can't start while it
/// (or what it needs) is still Disabled.
fn restore_plan(priors: &[Prior]) -> Vec<Cmd> {
    let all: Vec<Cmd> = priors.iter().flat_map(restore_cmds).collect();
    let is_start = |c: &Cmd| c.0 == "sc" && c.1.first().map_or(false, |a| a == "start");
    let (starts, settings): (Vec<Cmd>, Vec<Cmd>) = all.into_iter().partition(|c| is_start(c));
    settings.into_iter().chain(starts).collect()
}

/// Put back exactly what `turn_off` found.
pub fn restore(priors: &[Prior]) -> (bool, String) {
    let mut failed = Vec::new();
    for c in restore_plan(priors) {
        let (ok, out) = run(&c);
        // Starting a service that is already running is fine (1056).
        if !ok && !(c.1.first().map_or(false, |a| a == "start") && out.contains("1056")) {
            failed.push(format!("{} {}: {}", c.0, c.1.join(" "), out));
        }
    }
    if failed.is_empty() { (true, "previous settings restored".into()) } else { (false, failed.join("; ")) }
}

// ── Background worker ──────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum Job {
    TurnOff { target: Target, feature: Feature },
    Restore { label: String, priors: Vec<Prior> },
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub job:    Job,
    pub ok:     bool,
    pub msg:    String,
    /// TurnOff: what was there before (for undo).
    pub priors: Vec<Prior>,
}

/// Runs switches off the UI thread (`sc` / `net` / `reg` take 50–2000 ms).
pub struct FeatureWorker {
    tx: Option<std::sync::mpsc::Sender<Job>>,
    rx: Option<std::sync::mpsc::Receiver<Outcome>>,
}

impl FeatureWorker {
    pub fn spawn() -> Self {
        let (job_tx, job_rx) = std::sync::mpsc::channel::<Job>();
        let (out_tx, out_rx) = std::sync::mpsc::channel::<Outcome>();
        let ok = std::thread::Builder::new().name("feature_switch".into()).spawn(move || {
            for job in job_rx {
                let (ok, msg, priors) = match &job {
                    Job::TurnOff { feature, .. } => { let (ok, p, m) = turn_off(feature); (ok, m, p) }
                    Job::Restore { priors, .. } => { let (ok, m) = restore(priors); (ok, m, Vec::new()) }
                };
                if out_tx.send(Outcome { job, ok, msg, priors }).is_err() { break; }
                crate::utils::wake::wake();
            }
        }).is_ok();
        if ok { Self { tx: Some(job_tx), rx: Some(out_rx) } } else { Self { tx: None, rx: None } }
    }

    /// False if the worker isn't running (nothing was queued).
    pub fn submit(&self, job: Job) -> bool {
        self.tx.as_ref().map_or(false, |tx| tx.send(job).is_ok())
    }

    pub fn drain(&self) -> Vec<Outcome> {
        self.rx.as_ref().map_or_else(Vec::new, |rx| rx.try_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_sc_and_reg_output() {
        let qc = "[SC] QueryServiceConfig SUCCESS\r\n\r\nSERVICE_NAME: LanmanServer\r\n        TYPE               : 20  WIN32_SHARE_PROCESS \r\n        START_TYPE         : 2   AUTO_START\r\n";
        assert_eq!(parse_start(qc), Some(Start::Auto));
        assert_eq!(parse_start("        START_TYPE         : 2   AUTO_START  (DELAYED)"), Some(Start::DelayedAuto));
        assert_eq!(parse_start("        START_TYPE         : 3   DEMAND_START"), Some(Start::Demand));
        assert_eq!(parse_start("        START_TYPE         : 4   DISABLED"), Some(Start::Disabled));
        assert_eq!(parse_start("        START_TYPE         : 1   SYSTEM_START"), None, "drivers: never");
        assert_eq!(parse_start("garbage"), None);
        assert_eq!(parse_running("        STATE              : 4  RUNNING \r\n"), Some(true));
        assert_eq!(parse_running("        STATE              : 1  STOPPED \r\n"), Some(false));
        let dep = "[SC] EnumDependentServices: entriesread = 3\r\n\r\nSERVICE_NAME: b\r\nDISPLAY_NAME: B\r\n        STATE              : 4  RUNNING \r\n\r\nSERVICE_NAME: com.docker.service\r\n        STATE              : 1  STOPPED \r\n\r\nSERVICE_NAME: a\r\n        STATE              : 4  RUNNING \r\n";
        assert_eq!(parse_running_dependents(dep), vec!["a".to_string(), "b".into()], "running ones only, in start order");
        assert!(parse_running_dependents("[SC] EnumDependentServices: entriesread = 0").is_empty());
        let reg = "\r\nHKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\r\n    fDenyTSConnections    REG_DWORD    0x1\r\n";
        assert_eq!(parse_reg_dword(reg, "fDenyTSConnections"), Some(1));
        assert_eq!(parse_reg_dword("    fDenyTSConnections    REG_DWORD    0x0", "fdenytsconnections"), Some(0));
        assert_eq!(parse_reg_dword("ERROR: The system was unable to find the specified registry key or value.", "fDenyTSConnections"), None);
    }

    #[test]
    fn only_safe_features_are_offered() {
        use crate::core::door_fix::Target;
        let smb = for_door(&Target::for_door(true, 445), r"", &[]).unwrap();
        assert_eq!(smb.switches, vec![Switch::Service { name: "LanmanServer".into(), display: "Server".into() }]);
        assert_eq!(for_door(&Target::for_door(true, 3389), "", &[]).unwrap().switches, vec![Switch::RemoteDesktop]);
        assert_eq!(for_door(&Target::for_door(false, 1900), "", &[]).unwrap().switches.len(), 3);
        assert!(for_door(&Target::for_door(true, 135), "", &[]).is_none(), "RPC is Windows itself");
        // A third-party service holding an unknown door: offered.
        let tight = [("tvnserver".to_string(), "TightVNC Server".to_string())];
        let f = for_door(&Target::for_door(true, 5800), r"C:\Program Files\TightVNC\tvnserver.exe", &tight).unwrap();
        assert_eq!(f.label, "the TightVNC Server service");
        // Windows' own programs, shared svchost groups, protected names, unknown holders: never.
        let win = format!(r"{}\System32\svchost.exe", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()));
        assert!(for_door(&Target::for_door(true, 5040), &win, &[("CDPSvc".into(), "Connected Devices Platform Service".into())]).is_none());
        let two = [("a".to_string(), "A".to_string()), ("b".to_string(), "B".to_string())];
        assert!(for_door(&Target::for_door(true, 7000), r"C:\Program Files\x\x.exe", &two).is_none(), "can't tell which");
        assert!(for_door(&Target::for_door(true, 7000), r"C:\Program Files\x\x.exe", &[("RpcSs".into(), "RPC".into())]).is_none());
        assert!(for_door(&Target::for_door(true, 7000), "", &tight).is_none(), "unknown holder path: don't guess");
        assert!(for_door(&Target::for_door(true, 7000), r"C:\Program Files\x\x.exe", &[]).is_none(), "not a service");
    }

    #[test]
    fn off_and_restore_commands_are_exact_opposites() {
        let s = Switch::Service { name: "SSDPSRV".into(), display: "SSDP Discovery".into() };
        let off = off_cmds(&s, true);
        assert_eq!(off[0], ("sc", vec!["config".into(), "SSDPSRV".into(), "start=".into(), "disabled".into()]));
        assert_eq!(off[1].0, "net", "stops dependents too");
        assert_eq!(off_cmds(&s, false).len(), 1, "not running: nothing to stop");
        let back = restore_cmds(&Prior::Service { name: "SSDPSRV".into(), start: Start::DelayedAuto, running: true, dependents: vec!["upnphost".into()] });
        assert_eq!(back[0].1, vec!["config".to_string(), "SSDPSRV".into(), "start=".into(), "delayed-auto".into()]);
        assert_eq!(back[1].1, vec!["start".to_string(), "SSDPSRV".into()]);
        assert_eq!(back[2].1, vec!["start".to_string(), "upnphost".into()], "what net stop /y stopped comes back");
        assert_eq!(restore_cmds(&Prior::Service { name: "x".into(), start: Start::Demand, running: false, dependents: vec![] }).len(), 1);
        // An undo saved before dependents were recorded still loads.
        let old: Prior = serde_json::from_str(r#"{"Service":{"name":"x","start":"Auto","running":true}}"#).unwrap();
        assert_eq!(old, Prior::Service { name: "x".into(), start: Start::Auto, running: true, dependents: vec![] });
        let rdp = off_cmds(&Switch::RemoteDesktop, false);
        assert!(rdp[0].1.contains(&"fDenyTSConnections".to_string()) && rdp[0].1.contains(&"1".to_string()));
        assert!(restore_cmds(&Prior::RemoteDesktop { deny: Some(0) })[0].1.contains(&"0".to_string()));
        assert_eq!(restore_cmds(&Prior::RemoteDesktop { deny: None })[0].1[0], "delete", "it wasn't set: unset it again");
        // Discovery: SSDP's stop took UPnP with it. Undo sets every start type
        // first, then starts — UPnP can't start while it is still Disabled.
        let plan = restore_plan(&[
            Prior::Service { name: "SSDPSRV".into(), start: Start::Demand, running: true, dependents: vec!["upnphost".into()] },
            Prior::Service { name: "upnphost".into(), start: Start::Demand, running: true, dependents: vec![] },
        ]);
        let first_start = plan.iter().position(|c| c.1[0] == "start").unwrap();
        assert!(plan[..first_start].iter().all(|c| c.1[0] == "config"), "{plan:?}");
        assert_eq!(plan[first_start].1[1], "SSDPSRV", "what it depends on starts first");
        assert!(plan[first_start..].iter().all(|c| c.1[0] == "start"));
        // Never anything that deletes a service or touches another key.
        for c in off.iter().chain(back.iter()) { assert!(!c.1.iter().any(|a| a == "delete")); }
    }
}
