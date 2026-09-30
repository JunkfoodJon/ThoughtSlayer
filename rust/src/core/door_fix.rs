//! Closing doors (EXPOSURE fixes): a risky open port — File and Printer
//! Sharing, Remote Desktop, remote management, device discovery… — closed
//! with a named inbound Windows Firewall block rule. Asked first, undoable.
//!
//! Why a block rule rather than turning a Windows feature or service off:
//! * it closes the door only to OTHER computers — nothing on this PC stops
//!   working, and this PC can still use other computers' shares, printers and
//!   desktops (outbound is untouched);
//! * Windows Firewall block rules win over allow rules, so it holds even if a
//!   program or a setting added an allow rule for the port;
//! * it is exactly reversible (delete the rule), named `ThoughtSlayer_close_…`,
//!   listed in ALERTS → FIREWALL and undone from ACTIONS → HISTORY;
//! * it is Microsoft's own advice for exposed SMB (block inbound 445).
//!
//! A close can be scoped to public networks only (café / hotel / airport
//! Wi-Fi), so a file share keeps working at home while strangers can't knock.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

/// Every door-closing rule starts with this (a `ThoughtSlayer_` rule, so the
/// existing cleanup and listing find it).
pub const RULE_PREFIX: &str = "ThoughtSlayer_close_";

/// Which networks a close applies to (Windows Firewall profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// Public networks only — café, hotel, airport Wi-Fi.
    Public,
    /// Every network: public, private (home) and domain (work).
    Everywhere,
}

impl Scope {
    pub const ALL: [Scope; 2] = [Scope::Public, Scope::Everywhere];
    /// netsh `profile=` value.
    pub fn profile(self) -> &'static str { match self { Scope::Public => "public", Scope::Everywhere => "any" } }
    fn tag(self) -> &'static str { match self { Scope::Public => "public", Scope::Everywhere => "all" } }
    fn from_tag(t: &str) -> Option<Scope> {
        match t { "public" => Some(Scope::Public), "all" => Some(Scope::Everywhere), _ => None }
    }
    pub fn label(self) -> &'static str {
        match self { Scope::Public => "on public networks", Scope::Everywhere => "on every network" }
    }
    pub fn short(self) -> &'static str { match self { Scope::Public => "PUBLIC", Scope::Everywhere => "ALL" } }
}

/// A well-known door, the ports that make it up, and the right words.
#[derive(Debug)]
pub struct Family {
    pub id:   &'static str,
    pub name: &'static str,
    pub tcp:  &'static [u16],
    pub udp:  &'static [u16],
    /// Why it's a way in, one sentence.
    pub why:   &'static str,
    /// What stops working, for other computers.
    pub stops: &'static str,
    /// What keeps working.
    pub stays: &'static str,
    /// The scope to suggest.
    pub suggest: Scope,
    /// Closing it would cut a remote session to this PC made through it.
    pub cuts_remote_session: bool,
}

/// The common doors worth closing. Deliberately left out: LLMNR / mDNS
/// (their risk is this PC's own lookups being answered by an attacker — an
/// inbound block doesn't fix that, and saying it would is security theater)
/// and DHCP / DNS / NTP (closing them breaks the network).
pub const FAMILIES: &[Family] = &[
    Family {
        id: "smb", name: "File and Printer Sharing", tcp: &[445, 139], udp: &[137, 138],
        why: "Shared folders and printers (SMB / NetBIOS) \u{2014} how worms like WannaCry spread and how attackers move from one computer to the next.",
        stops: "Other computers can't open this PC's shared folders or printers.",
        stays: "This PC can still use shared folders and printers on other computers.",
        suggest: Scope::Public, cuts_remote_session: false,
    },
    Family {
        id: "rdp", name: "Remote Desktop", tcp: &[3389], udp: &[3389],
        why: "Full remote control of this PC \u{2014} one of the most attacked doors on the internet.",
        stops: "No one can connect to this PC with Remote Desktop.",
        stays: "You can still use Remote Desktop to reach other computers.",
        suggest: Scope::Everywhere, cuts_remote_session: true,
    },
    Family {
        id: "winrm", name: "PowerShell remoting (WinRM)", tcp: &[5985, 5986], udp: &[],
        why: "Runs commands on this PC from another computer.",
        stops: "No one can run remote PowerShell commands on this PC.",
        stays: "You can still use PowerShell remoting to reach other computers.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
    Family {
        id: "rpc", name: "Remote management (RPC)", tcp: &[135], udp: &[],
        why: "Lets another computer manage this one (WMI, remote services) \u{2014} used to spread inside networks.",
        stops: "Other computers can't manage this PC remotely (rarely needed at home; work PCs may rely on it).",
        stays: "Everything on this PC keeps working.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
    Family {
        id: "discovery", name: "Device discovery (UPnP / SSDP / WS-Discovery)", tcp: &[2869, 5357, 5358], udp: &[1900, 3702],
        why: "Announces this PC to every device on the network and answers their questions \u{2014} a map for anyone looking, and old UPnP code has had serious holes.",
        stops: "Other devices won't discover this PC (media sharing from it, casting to it).",
        stays: "This PC can still find printers, TVs and speakers.",
        suggest: Scope::Public, cuts_remote_session: false,
    },
    Family {
        id: "vnc", name: "Remote screen control (VNC)", tcp: &[5900, 5901, 5902, 5903], udp: &[],
        why: "Shows and controls this screen from another computer \u{2014} often with weak or no passwords.",
        stops: "No one can view or control this screen with VNC.",
        stays: "You can still use VNC to reach other computers.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
    Family {
        id: "telnet", name: "Telnet", tcp: &[23], udp: &[],
        why: "Remote login with no encryption \u{2014} passwords cross the network in plain text.",
        stops: "No one can log in to this PC with Telnet.",
        stays: "You can still use Telnet to reach other devices.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
    Family {
        id: "ftp", name: "File transfer (FTP)", tcp: &[21], udp: &[],
        why: "An FTP server hands out this PC's files, usually without encryption.",
        stops: "Other computers can't fetch or upload files through this PC's FTP server.",
        stays: "You can still download from FTP servers elsewhere.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
    Family {
        id: "ssh", name: "Remote login (SSH server)", tcp: &[22], udp: &[],
        why: "Remote login to this PC \u{2014} safe with good keys, a target for password guessing without them.",
        stops: "No one can log in to this PC over SSH.",
        stays: "You can still use SSH to reach other computers.",
        suggest: Scope::Everywhere, cuts_remote_session: false,
    },
];

/// The well-known door a port belongs to.
pub fn family_of(tcp: bool, port: u16) -> Option<&'static Family> {
    FAMILIES.iter().find(|f| if tcp { f.tcp.contains(&port) } else { f.udp.contains(&port) })
}

fn family_by_id(id: &str) -> Option<&'static Family> {
    FAMILIES.iter().find(|f| f.id == id)
}

/// What one close covers: a well-known door (all its ports together), or a
/// single port.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    /// `smb`, or `tcp5040` for a single port.
    pub key:  String,
    pub name: String,
    pub tcp:  Vec<u16>,
    pub udp:  Vec<u16>,
}

impl Target {
    /// The close offered for a door.
    pub fn for_door(tcp: bool, port: u16) -> Target {
        match family_of(tcp, port) {
            Some(f) => Target::of_family(f),
            None => {
                let proto = if tcp { "TCP" } else { "UDP" };
                Target {
                    key: format!("{}{}", proto.to_ascii_lowercase(), port),
                    name: format!("{} {}", proto, port),
                    tcp: if tcp { vec![port] } else { Vec::new() },
                    udp: if tcp { Vec::new() } else { vec![port] },
                }
            }
        }
    }

    fn of_family(f: &Family) -> Target {
        Target { key: f.id.to_string(), name: f.name.to_string(), tcp: f.tcp.to_vec(), udp: f.udp.to_vec() }
    }

    /// Back from a rule's key (`smb`, `tcp5040`).
    pub fn from_key(key: &str) -> Option<Target> {
        if let Some(f) = family_by_id(key) { return Some(Target::of_family(f)); }
        let (tcp, rest) = if let Some(r) = key.strip_prefix("tcp") { (true, r) }
                          else { (false, key.strip_prefix("udp")?) };
        let port: u16 = rest.parse().ok().filter(|p| *p > 0)?;
        Some(Target::for_door(tcp, port)).filter(|t| t.key == key)
    }

    pub fn family(&self) -> Option<&'static Family> { family_by_id(&self.key) }

    /// "TCP 445, 139 · UDP 137, 138".
    pub fn ports_text(&self) -> String {
        let list = |v: &[u16]| v.iter().map(u16::to_string).collect::<Vec<_>>().join(", ");
        let mut parts = Vec::new();
        if !self.tcp.is_empty() { parts.push(format!("TCP {}", list(&self.tcp))); }
        if !self.udp.is_empty() { parts.push(format!("UDP {}", list(&self.udp))); }
        parts.join(" \u{00B7} ")
    }

    /// Closing it would cut a remote session made through it (Remote Desktop).
    pub fn cuts_remote_session(&self) -> bool {
        self.family().map_or(false, |f| f.cuts_remote_session)
    }
}

/// One inbound block rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSpec {
    pub name:     String,
    pub protocol: &'static str,
    /// Comma-separated local ports.
    pub ports:    String,
    pub profile:  &'static str,
}

impl RuleSpec {
    /// The `netsh advfirewall firewall add rule …` arguments.
    pub fn add_args(&self) -> Vec<String> {
        vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={}", self.name),
            "dir=in".into(),
            "action=block".into(),
            format!("protocol={}", self.protocol),
            format!("localport={}", self.ports),
            format!("profile={}", self.profile),
            "enable=yes".into(),
        ]
    }
}

/// The rules that close `t` for `scope` (one per protocol).
pub fn rules(t: &Target, scope: Scope) -> Vec<RuleSpec> {
    let mut out = Vec::new();
    for (proto, ports) in [("TCP", &t.tcp), ("UDP", &t.udp)] {
        if ports.is_empty() { continue; }
        out.push(RuleSpec {
            name: rule_name(&t.key, proto, scope),
            protocol: proto,
            ports: ports.iter().map(u16::to_string).collect::<Vec<_>>().join(","),
            profile: scope.profile(),
        });
    }
    out
}

fn rule_name(key: &str, proto: &str, scope: Scope) -> String {
    format!("{}{}_{}_{}", RULE_PREFIX, key, proto.to_ascii_lowercase(), scope.tag())
}

/// Every rule name a close of `t` for `scope` may have added.
pub fn rule_names(t: &Target, scope: Scope) -> Vec<String> {
    ["TCP", "UDP"].iter().map(|p| rule_name(&t.key, p, scope)).collect()
}

/// (target key, scope) from one of our rule names.
pub fn parse_close_rule(name: &str) -> Option<(String, Scope)> {
    let rest = name.strip_prefix(RULE_PREFIX)?;
    let mut it = rest.rsplitn(3, '_');
    let scope = Scope::from_tag(it.next()?)?;
    let proto = it.next()?;
    if proto != "tcp" && proto != "udp" { return None; }
    let key = it.next()?;
    if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric()) { return None; }
    Some((key.to_string(), scope))
}

/// Which doors are closed, from the live `ThoughtSlayer_` rule list:
/// target key → the scopes it is closed on.
pub fn closed(rule_list: &[String]) -> HashMap<String, Vec<Scope>> {
    let mut out: HashMap<String, Vec<Scope>> = HashMap::new();
    for r in rule_list {
        if let Some((key, scope)) = parse_close_rule(r) {
            let v = out.entry(key).or_default();
            if !v.contains(&scope) { v.push(scope); }
        }
    }
    out
}

// ── Windows Firewall state ─────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile { Domain, Private, Public }

/// Windows Firewall on/off per profile and the profile(s) in use now —
/// `None` where it couldn't be read (never guessed).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FwState {
    pub domain:  Option<bool>,
    pub private: Option<bool>,
    pub public:  Option<bool>,
    /// The profiles the connected networks use right now.
    pub current: Vec<Profile>,
}

fn profile_header(line: &str) -> Option<Profile> {
    let l = line.trim().to_ascii_lowercase();
    if !l.ends_with("profile settings:") { return None; }
    if l.starts_with("domain") { Some(Profile::Domain) }
    else if l.starts_with("private") { Some(Profile::Private) }
    else if l.starts_with("public") { Some(Profile::Public) }
    else { None }
}

/// Read `netsh advfirewall show allprofiles state` and `… show currentprofile
/// state` output. Non-English output reads as unknown.
pub fn parse_state(allprofiles: &str, currentprofile: &str) -> FwState {
    let mut st = FwState::default();
    let mut cur: Option<Profile> = None;
    for line in allprofiles.lines() {
        if let Some(p) = profile_header(line) { cur = Some(p); continue; }
        let t = line.trim();
        if let (Some(p), Some(v)) = (cur, t.strip_prefix("State")) {
            let on = match v.trim().to_ascii_uppercase().as_str() { "ON" => Some(true), "OFF" => Some(false), _ => None };
            match p {
                Profile::Domain => st.domain = on,
                Profile::Private => st.private = on,
                Profile::Public => st.public = on,
            }
        }
    }
    for line in currentprofile.lines() {
        if let Some(p) = profile_header(line) {
            if !st.current.contains(&p) { st.current.push(p); }
        }
    }
    st
}

/// Ask Windows (two `netsh` reads, ~0.2 s — call off the UI thread).
pub fn probe_state() -> FwState {
    let run = |args: &[&str]| crate::utils::proc::quiet_command("netsh").args(args).output().ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
    parse_state(&run(&["advfirewall", "show", "allprofiles", "state"]),
                &run(&["advfirewall", "show", "currentprofile", "state"]))
}

/// What the user should know before closing `scope`: the firewall being off
/// where the rule would apply, or a public-only rule not touching the network
/// they're on. Empty when there's nothing to add.
pub fn state_notes(scope: Scope, st: &FwState) -> Vec<String> {
    let mut out = Vec::new();
    let off: Vec<&str> = match scope {
        Scope::Public => [(st.public, "public")].iter().filter(|(s, _)| *s == Some(false)).map(|(_, n)| *n).collect(),
        Scope::Everywhere => [(st.domain, "work (domain)"), (st.private, "private"), (st.public, "public")]
            .iter().filter(|(s, _)| *s == Some(false)).map(|(_, n)| *n).collect(),
    };
    if !off.is_empty() {
        out.push(format!("Windows Firewall is OFF on {} networks \u{2014} the rule does nothing there until it's turned back on.",
            off.join(" and ")));
    }
    if scope == Scope::Public && !st.current.is_empty() && !st.current.contains(&Profile::Public) {
        out.push("You're on a private or work network right now \u{2014} this changes nothing here; it takes effect whenever you join public Wi-Fi.".into());
    }
    out
}

/// This session is a Remote Desktop session (closing Remote Desktop now would
/// cut the person using ThoughtSlayer off from this PC).
pub fn in_remote_session() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "user32")]
        extern "system" { fn GetSystemMetrics(index: i32) -> i32; }
        const SM_REMOTESESSION: i32 = 0x1000;
        unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
    }
    #[cfg(not(windows))]
    { false }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_map_to_their_door() {
        assert_eq!(family_of(true, 445).map(|f| f.id), Some("smb"));
        assert_eq!(family_of(false, 137).map(|f| f.id), Some("smb"));
        assert_eq!(family_of(true, 3389).map(|f| f.id), Some("rdp"));
        assert_eq!(family_of(false, 1900).map(|f| f.id), Some("discovery"));
        assert!(family_of(false, 445).is_none(), "SMB is TCP");
        assert!(family_of(false, 5353).is_none(), "mDNS: an inbound block wouldn't fix its risk");
        let t = Target::for_door(true, 139);
        assert_eq!((t.key.as_str(), t.name.as_str()), ("smb", "File and Printer Sharing"));
        assert_eq!(t.ports_text(), "TCP 445, 139 \u{00B7} UDP 137, 138");
        let one = Target::for_door(true, 5040);
        assert_eq!((one.key.as_str(), one.name.as_str(), one.ports_text().as_str()), ("tcp5040", "TCP 5040", "TCP 5040"));
        assert!(Target::for_door(true, 3389).cuts_remote_session());
        assert!(!t.cuts_remote_session());
    }

    #[test]
    fn rules_are_inbound_blocks_named_for_undo() {
        let t = Target::for_door(true, 445);
        let r = rules(&t, Scope::Public);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].name, "ThoughtSlayer_close_smb_tcp_public");
        assert_eq!(r[1].name, "ThoughtSlayer_close_smb_udp_public");
        let args = r[0].add_args();
        for a in ["dir=in", "action=block", "protocol=TCP", "localport=445,139", "profile=public", "enable=yes"] {
            assert!(args.iter().any(|x| x == a), "{a} in {args:?}");
        }
        assert!(!args.iter().any(|x| x.starts_with("dir=out")), "never outbound");
        let all = rules(&Target::for_door(true, 5985), Scope::Everywhere);
        assert_eq!(all.len(), 1, "WinRM is TCP only");
        assert_eq!(all[0].profile, "any");
        // Everything a close adds is in the names an undo removes.
        for s in Scope::ALL {
            for spec in rules(&t, s) { assert!(rule_names(&t, s).contains(&spec.name)); }
        }
    }

    #[test]
    fn rule_names_round_trip_and_reject_others() {
        for (tcp, port) in [(true, 445), (true, 5040), (false, 1900), (false, 27036)] {
            let t = Target::for_door(tcp, port);
            for s in Scope::ALL {
                for spec in rules(&t, s) {
                    assert_eq!(parse_close_rule(&spec.name), Some((t.key.clone(), s)));
                }
            }
            assert_eq!(Target::from_key(&t.key).as_ref(), Some(&t));
        }
        assert_eq!(parse_close_rule("ThoughtSlayer_block_1.2.3.4_in"), None);
        assert_eq!(parse_close_rule("ThoughtSlayer_close_smb_tcp_sometimes"), None);
        assert_eq!(parse_close_rule("ThoughtSlayer_close__tcp_all"), None);
        assert_eq!(Target::from_key("tcp0"), None);
        assert_eq!(Target::from_key("tcp445"), None, "445 belongs to smb");
        assert_eq!(Target::from_key("nope"), None);
        let c = closed(&["ThoughtSlayer_close_smb_tcp_public".into(), "ThoughtSlayer_close_smb_udp_public".into(),
                         "ThoughtSlayer_close_rdp_tcp_all".into(), "ThoughtSlayer_block_9.9.9.9_out".into()]);
        assert_eq!(c.get("smb"), Some(&vec![Scope::Public]));
        assert_eq!(c.get("rdp"), Some(&vec![Scope::Everywhere]));
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn firewall_state_is_read_not_guessed() {
        let all = "\r\nDomain Profile Settings: \r\n----------------------------------------------------------------------\r\n\
                   State                                 ON\r\n\r\nPrivate Profile Settings: \r\n------\r\nState                                 ON\r\n\r\n\
                   Public Profile Settings: \r\n------\r\nState                                 OFF\r\nOk.\r\n";
        let cur = "\r\nPrivate Profile Settings: \r\n------\r\nState                                 ON\r\nOk.\r\n";
        let st = parse_state(all, cur);
        assert_eq!((st.domain, st.private, st.public), (Some(true), Some(true), Some(false)));
        assert_eq!(st.current, vec![Profile::Private]);
        let notes = state_notes(Scope::Public, &st);
        assert!(notes[0].contains("OFF on public"), "{notes:?}");
        assert!(notes[1].contains("private or work network"), "{notes:?}");
        assert!(state_notes(Scope::Everywhere, &st)[0].contains("OFF on public"));
        // Unreadable (another language, or netsh failed): nothing claimed.
        let unknown = parse_state("Profil de domaine :\nÉtat ACTIVÉ\n", "");
        assert_eq!(unknown, FwState::default());
        assert!(state_notes(Scope::Public, &unknown).is_empty());
        assert!(state_notes(Scope::Everywhere, &parse_state(all.replace("OFF", "ON").as_str(), "")).is_empty());
    }
}
