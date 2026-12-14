//! Field Guide — plain-language explanations of everything ThoughtSlayer shows.
//!
//! One source of truth for every verdict, detection, connection state and
//! piece of jargon on screen. The GUIDE tab, hover text, "Explain" menu items
//! and the printable export all read from `ENTRIES`, so they can never drift
//! apart. Each entry answers the questions a non-expert has, in order:
//! *what is this? should I worry? is it often harmless? what do I do?* — with
//! the technical detail one step deeper, never first.
//!
//! **Coverage is enforced.** `signal_entry_id` matches every `SignalKind`
//! exhaustively, so a new detector does not compile until it is explained, and
//! a test checks every referenced id exists.
//!
//! **Built for the Action Center.** "What you can do" is typed (`Act`), not
//! prose: today each act carries instructions for doing it by hand; the Action
//! Center turns the same acts into one-click, reversible, logged actions.
//!
//! Pure data + string functions: no egui, no I/O except the caller writing the
//! exported HTML.

use crate::core::models::Classification;
use crate::core::signal::SignalKind;

// ── Types ──────────────────────────────────────────────────────────

/// Guide sections, in display order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    Verdict,
    Detection,
    Program,
    Defense,
    Network,
    State,
    System,
}

impl Category {
    pub const ALL: [Category; 7] = [
        Category::Verdict, Category::Detection, Category::Program, Category::Defense,
        Category::Network, Category::State, Category::System,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Category::Verdict   => "Verdicts & alert levels",
            Category::Detection => "Detections",
            Category::Program   => "Common programs",
            Category::Defense   => "Defenses & your controls",
            Category::Network   => "Network basics",
            Category::State     => "Connection states",
            Category::System    => "ThoughtSlayer terms",
        }
    }

    pub fn blurb(self) -> &'static str {
        match self {
            Category::Verdict   => "How ThoughtSlayer labels connections and alerts.",
            Category::Detection => "What ThoughtSlayer can catch, and what each one means for you.",
            Category::Program   => "What the programs you'll see are, what's normal for them, and what would be unusual.",
            Category::Defense   => "The protections you control and how to use them.",
            Category::Network   => "The words on screen that come from networking.",
            Category::State     => "Where a connection is in its life.",
            Category::System    => "Words specific to ThoughtSlayer.",
        }
    }
}

/// "Should I worry?" — the default level for an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Concern {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Concern {
    pub fn answer(self) -> &'static str {
        match self {
            Concern::Info     => "No \u{2014} this is information.",
            Concern::Low      => "Probably not \u{2014} worth a glance.",
            Concern::Medium   => "Maybe \u{2014} take a look when you can.",
            Concern::High     => "Yes \u{2014} look now.",
            Concern::Critical => "Yes \u{2014} act now.",
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            Concern::Info => "INFO", Concern::Low => "LOW", Concern::Medium => "MEDIUM",
            Concern::High => "HIGH", Concern::Critical => "CRITICAL",
        }
    }
}

/// Something the user can do about an entry. The Action Center will perform
/// these directly; until then each says how to do it by hand.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Act {
    Inspect,
    MarkFriend,
    MarkFoe,
    BlockIp,
    Unblock,
    Kick,
    AllowForApp,
    ReviewPolicy,
    EndProcess,
    ScanFile,
    CheckLocation,
    OpenIncidents,
    TrustDevice,
    ArmDeception,
    UpdateLists,
    RunAsAdmin,
}

impl Act {
    pub fn label(self) -> &'static str {
        match self {
            Act::Inspect       => "Inspect it",
            Act::MarkFriend    => "Mark FRIEND",
            Act::MarkFoe       => "Mark FOE",
            Act::BlockIp       => "Block the address",
            Act::Unblock       => "Unblock",
            Act::Kick          => "Cut the connection",
            Act::AllowForApp   => "Allow it for this program",
            Act::ReviewPolicy  => "Review the policy",
            Act::EndProcess    => "End the program",
            Act::ScanFile      => "Scan for malware",
            Act::CheckLocation => "Check the file's location",
            Act::OpenIncidents => "Open INCIDENTS",
            Act::TrustDevice   => "Mark the device trusted",
            Act::ArmDeception  => "Arm DECEPTION",
            Act::UpdateLists   => "Update the threat lists",
            Act::RunAsAdmin    => "Run as Administrator",
        }
    }

    /// How to do it today, by hand.
    pub fn how_today(self) -> &'static str {
        match self {
            Act::Inspect       => "Right-click the connection, alert or map marker \u{2192} Inspect.",
            Act::MarkFriend    => "Right-click the connection or alert \u{2192} Mark FRIEND. Your mark always wins.",
            Act::MarkFoe       => "Right-click the connection or alert \u{2192} Mark FOE.",
            Act::BlockIp       => "Right-click \u{2192} Block IP (needs Administrator). Undo any time: ALERTS \u{2192} FIREWALL \u{2192} unblock.",
            Act::Unblock       => "ALERTS tab \u{2192} FIREWALL list \u{2192} unblock.",
            Act::Kick          => "Right-click the connection \u{2192} Kick Connection. It can reconnect unless you also block it.",
            Act::AllowForApp   => "Right-click the connection \u{2192} Zero-Trust: allow <address> for <program>.",
            Act::ReviewPolicy  => "Open the POLICY tab.",
            Act::EndProcess    => "Not a button yet: use Task Manager \u{2192} Details, or a SOAR playbook.",
            Act::ScanFile      => "Outside ThoughtSlayer: run a scan in Windows Security (or your antivirus).",
            Act::CheckLocation => "Double-click the connection in the MONITOR table: the expanded row shows the file's path and signer.",
            Act::OpenIncidents => "Open the INCIDENTS tab.",
            Act::TrustDevice   => "DEVICES tab \u{2192} trust toggle on that device.",
            Act::ArmDeception  => "DASHBOARD \u{2192} DEFENSES card \u{2192} DECEPTION \u{2192} arm.",
            Act::UpdateLists   => "DASHBOARD \u{2192} INTEL & IOC card \u{2192} update lists (downloads the public lists).",
            Act::RunAsAdmin    => "Close ThoughtSlayer and start it with \"Run as administrator\".",
        }
    }
}

/// Where in the app an entry shows up (the GUIDE can take you there).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Place {
    Dashboard,
    Monitor,
    Alerts,
    Incidents,
    Log,
    Map,
    Graph,
    Devices,
    Policy,
    Exposure,
}

impl Place {
    pub fn label(self) -> &'static str {
        match self {
            Place::Dashboard => "DASHBOARD",
            Place::Monitor   => "MONITOR table",
            Place::Alerts    => "ALERTS",
            Place::Incidents => "INCIDENTS",
            Place::Log       => "LOG",
            Place::Map       => "MAP",
            Place::Graph     => "GRAPH",
            Place::Devices   => "DEVICES",
            Place::Policy    => "POLICY",
            Place::Exposure  => "EXPOSURE",
        }
    }
}

/// One explained term.
#[derive(Debug)]
pub struct GuideEntry {
    /// Stable key (used by links, tests and the Action Center).
    pub id:        &'static str,
    /// The word as it appears on screen.
    pub term:      &'static str,
    /// Its plain-English name.
    pub name:      &'static str,
    pub category:  Category,
    pub concern:   Concern,
    /// One sentence, no jargon.
    pub plain:     &'static str,
    /// A little more: what's going on and why it matters.
    pub means:     &'static str,
    /// Common harmless causes ("" = none worth listing).
    pub innocent:  &'static str,
    /// What to do, in plain words.
    pub todo:      &'static str,
    pub actions:   &'static [Act],
    pub places:    &'static [Place],
    /// Related entries (ids) for "see also" navigation.
    pub related:   &'static [&'static str],
    /// One step deeper: ATT&CK id, thresholds, data sources.
    pub technical: &'static str,
    /// Other spellings / keywords that should find this entry.
    pub aliases:   &'static [&'static str],
}

const BLANK: GuideEntry = GuideEntry {
    id: "", term: "", name: "", category: Category::System, concern: Concern::Info,
    plain: "", means: "", innocent: "", todo: "", actions: &[], places: &[],
    related: &[], technical: "", aliases: &[],
};

// ── Content ────────────────────────────────────────────────────────

pub static ENTRIES: &[GuideEntry] = &[
    // ── Verdicts & alert levels ──
    GuideEntry {
        id: "verdict", term: "STATUS", name: "The verdict column",
        category: Category::Verdict,
        plain: "ThoughtSlayer's verdict on each connection: FRIEND (trusted), FOE (evidence of danger) or UNKNOWN (no evidence either way \u{2014} the normal state).",
        means: "Every connection gets exactly one verdict. FOE always comes with a reason; UNKNOWN is where ordinary internet traffic lives and is still watched by every detector.",
        todo: "Hover or right-click a row \u{2192} Explain to read about its verdict.",
        places: &[Place::Monitor, Place::Map, Place::Graph], related: &["friend", "foe", "unknown"],
        technical: "Order: your marks \u{2192} local/private addresses \u{2192} misused built-in tools \u{2192} private DNS bypass \u{2192} your foe lists \u{2192} blocklists \u{2192} honeypot score \u{2192} Zero-Trust policy \u{2192} your friend lists \u{2192} UNKNOWN. First match wins; a signature or spawn-chain problem can still upgrade it to FOE.",
        aliases: &["verdict", "classification"], ..BLANK
    },
    GuideEntry {
        id: "friend", term: "FRIEND", name: "Trusted",
        category: Category::Verdict,
        plain: "ThoughtSlayer trusts this connection.",
        means: "It stays inside your own computer or home/office network, or it goes to an address you (or your lists) marked as safe.",
        todo: "Nothing to do. If you don't recognise it, you can mark it FOE or UNKNOWN.",
        actions: &[Act::Inspect, Act::MarkFoe], places: &[Place::Monitor, Place::Map, Place::Graph],
        related: &["foe", "unknown", "local-network", "friends-list"],
        technical: "Automatic for loopback and private (LAN) addresses; manual marks are stored in data/friends.json.",
        aliases: &["trusted", "friendly"], ..BLANK
    },
    GuideEntry {
        id: "foe", term: "FOE", name: "Dangerous",
        category: Category::Verdict, concern: Concern::High,
        plain: "ThoughtSlayer has evidence this connection is dangerous \u{2014} the reason is written next to it.",
        means: "Something specific triggered it: the address is on a blocklist, the program is disguised or tampered with, it broke a rule you set, or its behaviour matched an attack pattern. Explain the alert to read about that reason.",
        innocent: "Blocklists sometimes include shared cloud, VPN or hosting addresses that a harmless service also uses.",
        todo: "Read the reason. If you don't recognise the program or the destination, block the address and inspect the program. If you know it's fine, mark it FRIEND \u{2014} your mark always wins.",
        actions: &[Act::Inspect, Act::BlockIp, Act::Kick, Act::MarkFriend],
        places: &[Place::Monitor, Place::Alerts, Place::Map, Place::Graph],
        related: &["intel", "masquerade", "policy", "honeypot"],
        technical: "FOE connections also trigger the klaxon, a toast, and the red THREAT ACTIVE status.",
        aliases: &["dangerous", "hostile"], ..BLANK
    },
    GuideEntry {
        id: "unknown", term: "UNKNOWN", name: "Not yet explained",
        category: Category::Verdict,
        plain: "No evidence of danger, but not every fact explains it yet. It is not a warning.",
        means: "ThoughtSlayer only says FOE with evidence, and FRIEND when it's local or on your trusted list. Everything else is UNKNOWN \u{2014} and when every fact accounts for it (verified publisher, proper install folder, a destination it looked up itself or always uses) it is shown as ROUTINE instead. What stays UNKNOWN is the traffic worth a glance. Every detector watches both.",
        todo: "Expand the row (double-click) to read the evidence. Mark it FRIEND to quiet it, or FOE to flag it.",
        actions: &[Act::Inspect, Act::MarkFriend, Act::MarkFoe], places: &[Place::Monitor, Place::Map],
        related: &["friend", "foe", "routine", "evidence"],
        aliases: &["UNKNWN", "unexplained"], ..BLANK
    },
    GuideEntry {
        id: "contested", term: "CONTESTED", name: "Your trust vs a threat list",
        category: Category::Verdict, concern: Concern::Low,
        plain: "You marked this address FRIEND, but it is on a threat list. Your mark still wins \u{2014} ThoughtSlayer just won't hide the conflict.",
        means: "Addresses change hands: a cloud or hosting address you trusted a year ago can belong to someone else today, and lists sometimes include shared addresses by mistake. When the two disagree, you decide: keep trusting it (asked again only when the lists change), take your mark off, or block it.",
        innocent: "Shared cloud, CDN and VPN addresses often land on lists by mistake.",
        todo: "If you still know who this is, keep trusting it. If you're not sure any more, remove your mark or block it.",
        actions: &[Act::BlockIp, Act::Inspect], places: &[Place::Monitor],
        related: &["friend", "intel", "friends-list"],
        technical: "Checked on every new connection to an address you marked FRIEND. The date of your mark is kept in data/friends.json (marked_at); \"keep trusting\" is remembered per threat-list generation (contest_ack).",
        aliases: &["conflict", "contested mark"], ..BLANK
    },
    GuideEntry {
        id: "routine", term: "ROUTINE", name: "Explained by the evidence",
        category: Category::Verdict,
        plain: "Every fact ThoughtSlayer has accounts for this connection \u{2014} an ordinary program doing an ordinary thing.",
        means: "ROUTINE is earned, never assumed: the program is signed by a verified publisher, installed in a proper place, the same program as always, never named in a detection, and it is going somewhere it looked up itself or always goes. It is not a trust mark: if anything changes, it goes back to UNKNOWN and every detector still watches it.",
        todo: "Nothing. Expand the row to see the evidence behind it.",
        actions: &[Act::Inspect], places: &[Place::Monitor, Place::Map, Place::Dashboard],
        related: &["unknown", "evidence", "signed"],
        technical: "Explanation layer over UNKNOWN (classification is unchanged). Needs: verified signature; an install location (Windows, Program Files, Store, per-user installs, app data \u{2014} not Temp, Downloads or a network share); a recorded non-impostor identity; DNS provenance 'resolved by itself' or a destination network already in its learned habits; no fresh download mark; not named in any detection for 30 min; all facts settled.",
        aliases: &["explained", "ordinary"], ..BLANK
    },
    GuideEntry {
        id: "evidence", term: "EVIDENCE", name: "Why a connection is what it is",
        category: Category::Verdict,
        plain: "The facts behind a verdict, each weighed and written in plain words.",
        means: "For every connection ThoughtSlayer lists what it knows \u{2014} who signed the program, where it lives, whether it is its usual self, whether it looked the address up, whether the destination is part of its habits, where the file came from \u{2014} with a plus or minus for each. The strongest reasons are shown first; the bar shows the balance. More independent facts mean more confidence.",
        todo: "Double-click a row in MONITOR to read its evidence.",
        places: &[Place::Monitor], related: &["routine", "unknown", "signed"],
        technical: "Hand-set weights (no hidden model): signed +25, install location +15, same identity +10, resolved by itself +20, usual network +15, raw address \u{2212}25, unsigned \u{2212}20, Temp/Downloads \u{2212}20, fresh download \u{2212}20, impostor \u{2212}60, named in a detection \u{2212}40. Score clamped to \u{00B1}100; confidence grows with the number of independent facts.",
        aliases: &["why", "reasons", "score", "confidence"], ..BLANK
    },
    GuideEntry {
        id: "alert-info", term: "INFO", name: "Status note",
        category: Category::Verdict,
        plain: "A status note from ThoughtSlayer itself \u{2014} nothing happened that needs you.",
        todo: "Nothing.", places: &[Place::Alerts], ..BLANK
    },
    GuideEntry {
        id: "alert-warn", term: "WARN", name: "Worth a look",
        category: Category::Verdict, concern: Concern::Low,
        plain: "Something unusual worth a look, or a problem with ThoughtSlayer's own setup (like missing permissions).",
        means: "Behaviour detectors \u{2014} new ports, new destinations, rule trips \u{2014} report as WARN. It's a nudge, not a verdict.",
        todo: "Read it; right-click \u{2192} Explain for the specific detection.",
        places: &[Place::Alerts], related: &["baseline", "anomaly", "rule"], ..BLANK
    },
    GuideEntry {
        id: "alert-hpot", term: "HPOT", name: "Suspicious-server alert",
        category: Category::Verdict, concern: Concern::Medium,
        plain: "An alert from the server-scoring engine: honeypots, regular check-ins (beaconing) and mining signs.",
        todo: "Right-click \u{2192} Explain for the specific reason.",
        places: &[Place::Alerts], related: &["honeypot", "beacon", "miner"], ..BLANK
    },
    GuideEntry {
        id: "alert-policy", term: "POLICY (alert)", name: "Your rules at work",
        category: Category::Verdict, concern: Concern::Low,
        plain: "Something was judged against a rule you set \u{2014} a Zero-Trust allow-list or a per-program policy.",
        todo: "Read it; the POLICY tab shows and edits the rules.",
        places: &[Place::Alerts, Place::Policy], related: &["policy", "zero-trust"], ..BLANK
    },

    // ── Detections ──
    GuideEntry {
        id: "intel", term: "INTEL", name: "Known-bad address",
        category: Category::Detection, concern: Concern::High,
        plain: "The destination is on a threat-intelligence blocklist \u{2014} a public list of servers seen attacking people or controlling malware.",
        means: "ThoughtSlayer keeps these lists on your machine and checks every connection against them offline. A hit means someone reported that address for bad behaviour. Tor exit nodes are flagged for ordinary programs; a browser going through Tor is only noted.",
        innocent: "Big clouds and VPNs reuse addresses, so a list can include an address a harmless service now uses. Lists also go stale.",
        todo: "If you don't know the program, block the address and inspect the program. If it's a service you trust, mark the address FRIEND.",
        actions: &[Act::BlockIp, Act::Inspect, Act::MarkFriend, Act::UpdateLists],
        places: &[Place::Monitor, Place::Alerts, Place::Map], related: &["foe", "lists", "asn-drop"],
        technical: "MITRE ATT&CK T1071 (Application Layer Protocol). Lists in data/blocklists: FireHOL, abuse.ch Feodo/SSLBL, IPsum, Spamhaus DROP/EDROP, Emerging Threats, Tor exits.",
        aliases: &["blocklist", "tor-exit", "tor", "threat intel"], ..BLANK
    },
    GuideEntry {
        id: "asn-drop", term: "ASN-DROP", name: "Criminal network",
        category: Category::Detection, concern: Concern::High,
        plain: "The destination belongs to a network that Spamhaus lists as run by, or for, criminals.",
        means: "Some whole networks exist to host spam, malware and botnets. Spamhaus's \"Don't Route Or Peer\" list names them; legitimate services essentially never live there.",
        innocent: "Very rare.",
        todo: "Block the address and find out which program made the connection.",
        actions: &[Act::BlockIp, Act::Inspect], places: &[Place::Monitor, Place::Alerts],
        related: &["asn", "intel"],
        technical: "T1071. Matched by the destination's AS number against data/blocklists/spamhaus_asndrop.json.",
        aliases: &["spamhaus", "drop"], ..BLANK
    },
    GuideEntry {
        id: "masquerade", term: "MASQUERADE", name: "Fake system program",
        category: Category::Detection, concern: Concern::Critical,
        plain: "A program is using the name of a Windows system file but isn't signed by Microsoft \u{2014} a classic disguise.",
        means: "Windows' own programs (svchost.exe, lsass.exe and friends) are always digitally signed. Malware copies their names to blend into the process list. An unsigned file with one of those names is very likely an impostor.",
        innocent: "Rare: a damaged Windows update or security catalog can make a genuine file fail its signature check.",
        todo: "Check where the file lives \u{2014} real system files are in C:\\Windows. Run a full antivirus scan, block its connections, and end it if the scan confirms.",
        actions: &[Act::CheckLocation, Act::ScanFile, Act::BlockIp, Act::EndProcess],
        places: &[Place::Monitor, Place::Alerts], related: &["signed", "binary-swap", "spawn-chain"],
        technical: "T1036 (Masquerading). Signatures checked with WinVerifyTrust (embedded or catalog) on a background thread; rows show \"verifying\u{2026}\" until the answer arrives.",
        aliases: &["integrity", "impostor"], ..BLANK
    },
    GuideEntry {
        id: "spawn-chain", term: "SPAWN-CHAIN", name: "Odd program family tree",
        category: Category::Detection, concern: Concern::High,
        plain: "A program was started by one that normally never starts it \u{2014} like Word launching PowerShell.",
        means: "Malicious documents and links often make an everyday program launch a command tool, which then downloads the real malware. ThoughtSlayer watches who started whom and flags known-dangerous pairs.",
        innocent: "Some office macros, installers and admin scripts do this on purpose, especially at work.",
        todo: "Think about what you just did. If you opened an unexpected document or link, treat it as serious: block the connection and scan the machine.",
        actions: &[Act::Inspect, Act::Kick, Act::BlockIp, Act::ScanFile],
        places: &[Place::Monitor, Place::Alerts, Place::Incidents], related: &["lolbin", "incident"],
        technical: "T1059 (Command and Scripting Interpreter). The expanded table row shows the full parent chain.",
        aliases: &["suspicious spawn chain", "spawn chain", "parent"], ..BLANK
    },
    GuideEntry {
        id: "lolbin", term: "LOLBIN", name: "Built-in tool misused",
        category: Category::Detection, concern: Concern::High,
        plain: "A Windows tool that attackers often misuse (like certutil or mshta) reached something that isn't a Microsoft service \u{2014} including files people host on Microsoft's own cloud.",
        means: "\"Living off the land\" means using tools already on the machine so nothing new looks suspicious. Tools like certutil, mshta, rundll32 and bitsadmin rarely need anything but Microsoft; when they reach elsewhere, it's often to download something malicious. Attackers know Microsoft's addresses look safe, so they host payloads on Azure storage, SharePoint or a rented Azure server \u{2014} ThoughtSlayer judges the service the tool reached, not the address.",
        innocent: "Some enterprise installers and management tools use these legitimately.",
        todo: "Check what started it (expanded row \u{2192} spawn chain). Block the address unless you know why it happened.",
        actions: &[Act::CheckLocation, Act::BlockIp, Act::Inspect],
        places: &[Place::Monitor, Place::Alerts], related: &["spawn-chain"],
        technical: "Classifier step: certutil, mshta, regsvr32, wscript, cscript, msiexec, rundll32, bitsadmin, installutil, cmstp and others. Judged by the name looked up: Microsoft's own services and certificate revocation checks are fine; customer-hosted services (Azure Blob / App Service / VMs / CDN / Front Door, SharePoint, OneDrive, GitHub) and any other site are FOE. A Microsoft-cloud address with no name yet waits up to 8 s for the lookup; none at all (while DNS telemetry was watching) is FOE.",
        aliases: &["living off the land", "certutil", "mshta", "rundll32"], ..BLANK
    },
    GuideEntry {
        id: "doh-bypass", term: "DOH-BYPASS", name: "Hidden name lookups",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program other than a browser talked straight to an encrypted DNS service, which hides what names it looks up.",
        means: "Programs normally ask Windows to look up names, which ThoughtSlayer can see. Talking directly to a DNS-over-HTTPS service skips that \u{2014} good for privacy in a browser, but also a way for malware to hide where it's going.",
        innocent: "Some privacy tools and VPN clients do this on purpose.",
        todo: "If you don't recognise the program, block it and inspect it.",
        actions: &[Act::Inspect, Act::BlockIp], places: &[Place::Monitor, Place::Alerts],
        related: &["dns", "direct-ip"],
        technical: "Classifier step: port 443 to a known public DoH resolver from a non-browser process \u{2192} FOE.",
        aliases: &["dns-over-https", "doh"], ..BLANK
    },
    GuideEntry {
        id: "honeypot", term: "HONEYPOT", name: "Suspicious server",
        category: Category::Detection, concern: Concern::Medium,
        plain: "The remote server shows several warning signs at once \u{2014} it may be a trap or attacker equipment.",
        means: "ThoughtSlayer scores each server on seven signs: many different ports, ports typical of decoys, old and new protocols mixed, a hosting network often abused, being on a blocklist, several of your programs talking to it, and regular timed check-ins. SUSPECT means some signs; HONEYPOT means enough to call it FOE.",
        innocent: "Game servers and some cloud hosts can collect a few of these signs.",
        todo: "Check which program talks to it. Block the address if nothing you use should.",
        actions: &[Act::Inspect, Act::BlockIp, Act::MarkFriend],
        places: &[Place::Alerts, Place::Monitor], related: &["beacon", "miner", "alert-hpot"],
        technical: "Score \u{2265} 60 \u{2192} FOE. Tunable in data/honeypot_config.json.",
        aliases: &["suspect", "hp-ports"], ..BLANK
    },
    GuideEntry {
        id: "beacon", term: "BEACON", name: "Regular check-ins",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program contacts the same server on a steady timer, like a heartbeat.",
        means: "Malware \"phones home\" to its controller at regular intervals to ask for instructions. The regularity itself is the clue.",
        innocent: "Update checkers, chat apps, sync tools and telemetry also check in on timers.",
        todo: "If the program is one you know and use, it's likely fine. If not, block the address and inspect the program.",
        actions: &[Act::Inspect, Act::BlockIp, Act::MarkFriend],
        places: &[Place::Alerts, Place::Incidents], related: &["honeypot"],
        technical: "T1071. Measured from the spacing of repeated connections to one address (low variation = regular).",
        aliases: &["beaconing", "heartbeat", "phone home"], ..BLANK
    },
    GuideEntry {
        id: "baseline", term: "BASELINE", name: "Unusual port for this program",
        category: Category::Detection, concern: Concern::Low,
        plain: "A program with a learned habit connected to a port it has never used before.",
        means: "ThoughtSlayer learns which \"doors\" (ports) each program usually uses. A new one might be a new feature \u{2014} or something slipped into the program.",
        innocent: "Updates add features; games and chat apps switch servers.",
        todo: "Usually nothing. Look closer only if it repeats or comes with other alerts.",
        actions: &[Act::Inspect], places: &[Place::Alerts], related: &["port", "learning"],
        technical: "T1571 (Non-Standard Port). Learns for 12 connections, then reports each new port once. data/port_baselines.json.",
        aliases: &["new remote port"], ..BLANK
    },
    GuideEntry {
        id: "anomaly", term: "ANOMALY", name: "Out-of-character destination or hour",
        category: Category::Detection, concern: Concern::Low,
        plain: "A program reached a network or country it never uses, or was active at an hour it never is.",
        means: "ThoughtSlayer learns each program's usual destinations and working hours. One new network alone stays quiet; a new network plus a new country is reported, and so is a new network at an hour the program never runs while nobody is at the keyboard.",
        innocent: "Travel, VPNs, new cloud regions, and scheduled night-time updates.",
        todo: "Glance at the destination. If the program is familiar and the country makes sense, it's likely fine.",
        actions: &[Act::Inspect], places: &[Place::Alerts], related: &["asn", "geo", "learning"],
        technical: "T1071. Score: new network 40 + new country 35 + off-hours 25; reports at 50+. Learns for 15 connections. Off-hours counts only after the program was seen on 7 different days, with no activity in that hour or the hour either side, and no keyboard or mouse input for 10 minutes. data/behavior_baselines.json.",
        aliases: &["new-asn", "new-country", "off-hours", "ueba"], ..BLANK
    },
    GuideEntry {
        id: "scan", term: "SCAN / SWEEP", name: "Port scan",
        category: Category::Detection, concern: Concern::Medium,
        plain: "SCAN: another computer knocked on many of your ports. SWEEP: a program here knocked on many ports of one remote computer.",
        means: "Attackers probe for open doors before breaking in. Inbound means someone is looking at you; outbound means something on your machine is doing the looking.",
        innocent: "Your own network tools, printers, and security scanners.",
        todo: "Inbound from the internet: block the source. Outbound: find out which program did it.",
        actions: &[Act::BlockIp, Act::Inspect], places: &[Place::Alerts], related: &["tripwire", "port"],
        technical: "T1046 (Network Service Discovery).",
        aliases: &["scan", "sweep", "port scan"], ..BLANK
    },
    GuideEntry {
        id: "lateral", term: "LATERAL", name: "Spreading across your network",
        category: Category::Detection, concern: Concern::High,
        plain: "One program contacted many different devices on your own network within a minute.",
        means: "Worms and intruders move from machine to machine inside a network. Touching ten or more local devices in 60 seconds is what that looks like.",
        innocent: "Network scanners, media and printer discovery, backup and admin tools.",
        todo: "If you don't recognise the program, disconnect the machine from the network and scan it.",
        actions: &[Act::Inspect, Act::Kick, Act::ScanFile], places: &[Place::Alerts, Place::Incidents],
        related: &["local-network", "lan-device"],
        technical: "T1021 (Remote Services).",
        aliases: &["lateral movement", "distinct lan hosts"], ..BLANK
    },
    GuideEntry {
        id: "rule", term: "RULE", name: "Behaviour rule tripped",
        category: Category::Detection, concern: Concern::Low,
        plain: "A behaviour rule tripped \u{2014} for example a burst of connections, or one program reaching many countries.",
        means: "Built-in rules watch for connection bursts from svchost, PowerShell or cmd, and any program contacting five or more countries within a minute. You can edit them in data/behavior_rules.json.",
        innocent: "Busy updates and content networks can trip the rate rules.",
        todo: "Look at the program named; adjust the rule if this is routine for you.",
        actions: &[Act::Inspect], places: &[Place::Alerts], related: &["anomaly"],
        technical: "T1071.", ..BLANK
    },
    GuideEntry {
        id: "policy", term: "POLICY", name: "Outside your allow-list",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program connected somewhere you didn't allow it to go.",
        means: "With Zero-Trust you give a program a list of places it may reach. In MONITOR mode anything else is flagged; in ENFORCE mode it's also blocked \u{2014} for that program only.",
        innocent: "The program legitimately started using a new server.",
        todo: "If it's expected, allow it (right-click \u{2192} Zero-Trust: allow). If not, keep it blocked.",
        actions: &[Act::AllowForApp, Act::ReviewPolicy, Act::BlockIp],
        places: &[Place::Policy, Place::Alerts], related: &["zero-trust", "alert-policy"],
        technical: "T1071. Policies in data/process_policies.json, edited from the POLICY tab.",
        aliases: &["zero-trust block", "auto-block", "egress", "allowlist"], ..BLANK
    },
    GuideEntry {
        id: "tripwire", term: "TRIPWIRE", name: "Someone touched a decoy",
        category: Category::Detection, concern: Concern::High,
        plain: "Something connected to a fake service ThoughtSlayer set out as bait. Nothing legitimate uses those ports.",
        means: "With DECEPTION armed, ThoughtSlayer listens on ports that look like remote desktop, file sharing or databases but serve nothing. Anyone knocking there is scanning or trying to break in.",
        innocent: "Your own security scan, or a network device doing discovery.",
        todo: "If the source is on the internet, block it. If it's inside your network, find out what that device is.",
        actions: &[Act::BlockIp], places: &[Place::Alerts, Place::Dashboard], related: &["deception", "scan"],
        technical: "T1046. Ports in data/deception_config.json; optional auto_block firewalls the source (Administrator only).",
        aliases: &["decoy port", "honeyport"], ..BLANK
    },
    GuideEntry {
        id: "listen", term: "LISTEN", name: "New listening port",
        category: Category::Detection,
        plain: "A program started accepting connections from others on a new port.",
        means: "Reserved for a future detection: this version of ThoughtSlayer does not raise it.",
        technical: "T1571. Declared on the signal bus for future use; nothing raises it in this build.",
        ..BLANK
    },
    GuideEntry {
        id: "dns-exfil", term: "DNS-EXFIL", name: "Data hidden in name lookups",
        category: Category::Detection, concern: Concern::High,
        plain: "Many unusual, random-looking name lookups under one domain \u{2014} a way to smuggle data out inside DNS.",
        means: "Name lookups usually pass through firewalls untouched, so attackers pack stolen data into long made-up names like 8f3kq2x9\u{2026}.example.com. The pattern is volume + many unique names + randomness under one domain.",
        innocent: "Some security, anti-spam and CDN services use long random names; known ones are allow-listed.",
        todo: "Find the program doing it and block that domain's servers.",
        actions: &[Act::Inspect, Act::BlockIp], places: &[Place::Alerts, Place::Incidents],
        related: &["dns", "dga", "etw"],
        technical: "T1048. Within 10 minutes: \u{2265} 20 queries, \u{2265} 15 unique subdomains, high entropy, a label \u{2265} 30 characters. Needs ETW.",
        aliases: &["dns tunneling", "tunnel"], ..BLANK
    },
    GuideEntry {
        id: "ioc", term: "IOC", name: "Matches a known-bad fingerprint",
        category: Category::Detection, concern: Concern::Critical,
        plain: "The program file, domain or network matches an indicator from a threat feed you loaded.",
        means: "An Indicator of Compromise is a fingerprint of known malware \u{2014} a file hash, a domain, a network. ThoughtSlayer checks your programs' fingerprints and destinations against the feeds in data/iocs, all offline.",
        innocent: "Feeds occasionally contain mistakes; check the feed's source.",
        todo: "Treat as serious: block the connection, scan the file, and end the program.",
        actions: &[Act::BlockIp, Act::ScanFile, Act::EndProcess, Act::Inspect],
        places: &[Place::Alerts, Place::Monitor], related: &["intel", "binary-swap"],
        technical: "T1588. STIX, MISP or plain-text feeds in data/iocs; program files fingerprinted with SHA-256.",
        aliases: &["ioc-hash", "indicator", "sha256", "hash"], ..BLANK
    },
    GuideEntry {
        id: "miner", term: "MINER", name: "Cryptocurrency mining",
        category: Category::Detection, concern: Concern::High,
        plain: "Signs of cryptocurrency mining \u{2014} a program using your computer's power to earn money for someone else.",
        means: "Miners talk to \"mining pools\" over the stratum protocol, usually on recognisable ports. In this version the sign appears inside HONEYPOT alerts as stratum(port).",
        innocent: "Mining software you installed on purpose.",
        todo: "If you didn't install a miner, find the program, end it and scan the machine.",
        actions: &[Act::Inspect, Act::EndProcess, Act::ScanFile], places: &[Place::Alerts],
        related: &["honeypot"],
        technical: "T1496 (Resource Hijacking). A separate MINER alert is not raised on its own in this build.",
        aliases: &["stratum", "mining", "cryptojacking"], ..BLANK
    },
    GuideEntry {
        id: "lan-device", term: "LAN-DEVICE", name: "New device on your network",
        category: Category::Detection, concern: Concern::Low,
        plain: "A device your network hadn't seen before just appeared.",
        means: "ThoughtSlayer quietly keeps a list of devices on your local network, read from this computer's own neighbour table \u{2014} it sends nothing. A new entry could be a guest's phone, or something that shouldn't be there.",
        innocent: "Guests, new gadgets, and phones that change their hardware address for privacy (shown as \"randomized MAC\").",
        todo: "If you don't recognise it, check your router's device list. Mark it trusted in DEVICES once you know it.",
        actions: &[Act::TrustDevice], places: &[Place::Devices, Place::Alerts], related: &["local-network"],
        technical: "T1046. Passive ARP/NDP neighbour table; data/lan_devices.json. Only neighbours on an adapter with a router count: a WSL / Hyper-V internal / Docker switch isn't your network (its VMs get a new address on every restart).",
        aliases: &["new lan device", "device", "mac"], ..BLANK
    },
    GuideEntry {
        id: "ghost-thread", term: "GHOST-THREAD", name: "Hidden code inside a program went online",
        category: Category::Detection, concern: Concern::High,
        plain: "A connection was made by code that isn't part of any program file on disk: it was written into the program's memory while it ran.",
        means: "Every normal thread starts in a loaded program file (the .exe or one of its DLLs). Code injected into a running program \u{2014} the way Cobalt Strike, Sliver and many loaders hide inside rundll32, explorer or a browser \u{2014} starts in plain memory instead. ThoughtSlayer checks where the thread that made each connection started; a start outside every file is that hidden code reaching out. On this kind of PC no normal program does it: measured, browsers, chat and .NET apps all start their threads in files.",
        innocent: "Customization tools that inject into programs on purpose (Windhawk is recognised and named as itself, not alarmed on); some anti-cheat and security products; debuggers.",
        todo: "If no such tool explains it: freeze the program (it keeps the evidence in memory), disconnect from the internet, and scan. The program itself may be genuine \u{2014} it is the code inside it that isn't.",
        actions: &[Act::Inspect, Act::EndProcess, Act::ScanFile], places: &[Place::Alerts, Place::Incidents], related: &["masquerade", "sideload", "impostor"],
        technical: "T1055 (Process Injection). Winsock-AFD ETW events 1018 AfdConnectWithAddress / 1021 AfdConnectExWithAddress (event-ID filtered, so Windows generates nothing else) are logged in the calling thread's context. For a public address the callback reads that thread's Win32 start address (NtQueryInformationThread) and the memory there (VirtualQueryEx): MEM_IMAGE is normal; MEM_PRIVATE / MEM_MAPPED executable memory fires, 85. A 4 KB executable stub of a known injector's shape in a process with its module loaded (Windhawk) is named and kept as evidence only. Once per program per session. Winsock-AFD is accepted without Administrator (measured), so your own programs are checked either way; Windows' own and other accounts' programs can only be read as Administrator.",
        aliases: &["process injection", "injected code", "shellcode", "reflective dll", "cobalt strike", "ghost thread", "hollowing"], ..BLANK
    },
    GuideEntry {
        id: "away", term: "AWAY", name: "What went online while nobody was at the keyboard",
        category: Category::Detection, concern: Concern::Low,
        plain: "After 10 minutes with no keyboard or mouse input, ThoughtSlayer notes every program that goes online, and sums it up in one line when you're back.",
        means: "Most programs that go online on their own are updaters, sync and chat \u{2014} that's an INFO line naming them. Malware likes to work when nobody is watching, so a program that is unsigned, reaches a network new to it or to this PC, or sends a lot while the PC is unattended is named in a WARN line. Watching a film or playing with a game pad is also \"no keyboard or mouse\", so the line says exactly that, not that you were away.",
        innocent: "Updates, cloud sync, backups and chat apps; a game or browser tab refreshing while you watch something.",
        todo: "Look at any program named under \"worth a look\". If you don't know it, inspect its connections in MONITOR and freeze it while you check.",
        actions: &[Act::Inspect], places: &[Place::Alerts], related: &["anomaly", "exfil", "unknown"],
        technical: "GetLastInputInfo (system-wide keyboard / mouse), checked every 10 s. A quiet period starts at the last input once 10 min have passed. Outgoing connections opened during it are noted per program (\u{2264} 64 programs, 3 networks each). Worth a look: a settled unsigned verdict; a network new to its habits (not browsers); a network no program on this PC had used; \u{2265} 50 MB sent by its connections opened in the period. Nothing is said if nothing went online.",
        aliases: &["while you were away", "idle", "unattended", "locked", "away"], ..BLANK
    },
    GuideEntry {
        id: "kernel", term: "KERNEL", name: "Stopped at the source",
        category: Category::Detection, concern: Concern::High,
        plain: "ThoughtSlayer's optional kernel driver blocked a connection before it happened \u{2014} or would have, in observe mode.",
        means: "With the driver installed, known-bad connections can be stopped before they open instead of cut afterwards. In OBSERVE mode nothing is blocked; it records what it would have blocked.",
        todo: "Nothing extra \u{2014} it was handled. Read the reason if it's a program you use.",
        actions: &[Act::Inspect], places: &[Place::Alerts],
        technical: "T1071. Needs the signed ts_wfp.sys driver beside the exe; mode in data/kernel_mode.json.",
        aliases: &["kernel-block", "kernel-observe", "would block", "wfp"], ..BLANK
    },
    GuideEntry {
        id: "direct-ip", term: "DIRECT-IP", name: "Connection without a name lookup",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program connected straight to an internet address without looking up a name first.",
        means: "Normal software almost always looks up a name (like update.example.com) before connecting. Malware with a built-in address often skips that step. ThoughtSlayer learns how often each program looks names up, so one that always does and suddenly doesn't stands out \u{2014} as does an unsigned program that never does.",
        innocent: "Games, video calls, VPNs and peer-to-peer apps often connect by address.",
        todo: "If you recognise the program and it's one of those, it's likely fine. Otherwise inspect it, and block the address if you can't explain it.",
        actions: &[Act::Inspect, Act::BlockIp, Act::MarkFriend],
        places: &[Place::Alerts, Place::Incidents], related: &["dns", "etw", "signed"],
        technical: "T1071. Judged 5 s after the connection opens. Trained program (\u{2265} 30 connections, < 10 % unexplained), or unsigned + \u{2265} 90 % unexplained (once per program). Needs ETW. data/dns_provenance.json.",
        aliases: &["hard-coded", "never resolved"], ..BLANK
    },
    GuideEntry {
        id: "binary-swap", term: "BINARY-SWAP", name: "Program file replaced",
        category: Category::Detection, concern: Concern::High,
        plain: "The program file at a location ThoughtSlayer knew was replaced by one that lost its signature or comes from a different publisher.",
        means: "Normal updates keep the same publisher. A trusted program that is suddenly unsigned \u{2014} or signed by someone else \u{2014} is what a hijacked program or tampered installer looks like.",
        innocent: "A vendor occasionally changes the company name on its certificate; both names are shown so you can judge.",
        todo: "Check the file's location and publisher. If you didn't update it, scan it and block its connections.",
        actions: &[Act::CheckLocation, Act::ScanFile, Act::BlockIp, Act::Inspect],
        places: &[Place::Alerts], related: &["signed", "masquerade"],
        technical: "T1554 (Compromise Host Software Binary). SHA-256 + publisher per file path across sessions (data/signer_ledger.json); a lost signature is re-checked after 2 minutes before alerting.",
        aliases: &["binary swapped", "tampered", "hijack"], ..BLANK
    },
    GuideEntry {
        id: "dga", term: "DGA", name: "Hunting for its controller",
        category: Category::Detection, concern: Concern::High,
        plain: "One program failed to look up many different random-looking website names in a short time.",
        means: "Some malware generates hundreds of random names a day; its owner registers just one. The program tries them until one answers. A burst of failures for gibberish names is that search.",
        innocent: "Rare: a broken app retrying bad names, or ad-blocking DNS (those names usually look like words).",
        todo: "Find the program named and scan the machine; block it if you don't recognise it.",
        actions: &[Act::Inspect, Act::ScanFile, Act::EndProcess],
        places: &[Place::Alerts, Place::Incidents], related: &["dns", "dns-exfil", "etw"],
        technical: "T1568.002 (Domain Generation Algorithms). \u{2265} 8 distinct failed domains in 2 minutes, \u{2265} 60 % machine-generated-looking. Needs ETW.",
        aliases: &["domain generation", "nxdomain", "random-looking domains"], ..BLANK
    },
    GuideEntry {
        id: "canary", term: "CANARY", name: "Decoy name touched",
        category: Category::Detection, concern: Concern::Critical,
        plain: "A program looked up one of the fake server names ThoughtSlayer planted as bait. Nothing legitimate ever does.",
        means: "Canary names exist only in ThoughtSlayer's decoys \u{2014} and in optional decoy files like an old remote-desktop shortcut or credentials note. Whatever looks one up has read the bait and is acting on it; the alert names the process.",
        innocent: "You opened a decoy file yourself, or tested it.",
        todo: "If it wasn't you, treat it as an intrusion: inspect the named process, block its connections, and scan the machine.",
        actions: &[Act::Inspect, Act::EndProcess, Act::ScanFile],
        places: &[Place::Alerts, Place::Dashboard], related: &["deception", "tripwire"],
        technical: "T1552 (Unsecured Credentials). Names end in .internal and never resolve publicly. Decoy files are opt-in: canary_files in data/deception_config.json.",
        aliases: &["canary names", "decoy hostname", "canary tripped"], ..BLANK
    },
    GuideEntry {
        id: "exfil", term: "EXFIL", name: "Unusual upload",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program that normally downloads suddenly sent a lot of data out.",
        means: "Most programs receive far more than they send. A large upload from one that usually doesn't can mean data is being stolen \u{2014} more so if it goes somewhere new or at an odd hour.",
        innocent: "You uploaded a file or video, or a backup ran.",
        todo: "If you weren't uploading anything, cut the connection and inspect the program.",
        actions: &[Act::Kick, Act::BlockIp, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["etw", "anomaly"],
        technical: "T1041 (Exfiltration Over C2 Channel). \u{2265} 20 MiB at \u{2265} 8:1 up:down, from a program with a download-heavy habit (\u{2265} 50 connections learned). Needs ETW. data/exfil_baselines.json.",
        aliases: &["upload anomaly", "exfiltration", "uploaded"], ..BLANK
    },
    GuideEntry {
        id: "impostor", term: "IMPOSTOR", name: "Wearing another program's name",
        category: Category::Detection, concern: Concern::High,
        plain: "A program is using the name of one you already have, but it isn't that program: the real one is signed by a known publisher, this one isn't (or is signed by someone else).",
        means: "Names are free to copy. Malware names itself chrome.exe or discord.exe and hides in a user folder so it blends into the process list \u{2014} and, before this check, it could even inherit trust given to the real program. ThoughtSlayer remembers who signs each program and where it lives, so a lookalike stands out. An impostor never earns the real program's trust.",
        innocent: "Developer tools (Playwright, Puppeteer, test runners) download their own unsigned copies of browsers; Chromium-based browsers that keep the name chrome.exe (Helium, Thorium, ungoogled-chromium) are signed by their own makers; portable or self-built copies of a program also look like this.",
        todo: "Check the file's location. If you didn't put it there, block its connections, scan the file, and freeze or end it.",
        actions: &[Act::CheckLocation, Act::ScanFile, Act::BlockIp, Act::EndProcess, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["masquerade", "binary-swap", "signed"],
        technical: "T1036.005 (Match Legitimate Name or Location). Identity = (name, publisher, folder class), remembered across sessions in data/identity_ledger.json. Fires when a name with an established signed identity (\u{2265} 2 sessions or \u{2265} 1 h) appears unsigned (sev 80, 85 in a user-writable folder) or signed by an unrelated publisher (70). Same publisher elsewhere, unsigned tools moving, and generic names (setup.exe, updater.exe\u{2026}) never fire. Reported once per identity.",
        aliases: &["identity shift", "lookalike", "impersonation", "fake program"], ..BLANK
    },
    GuideEntry {
        id: "downloaded", term: "DOWNLOADED", name: "Fresh download went online",
        category: Category::Detection, concern: Concern::Medium,
        plain: "An unsigned program that was downloaded from the internet just made its first connection.",
        means: "Windows marks every file saved from the internet with where it came from (the Mark of the Web). Most malware arrives exactly like this: downloaded, run, and immediately calling home. ThoughtSlayer reads that mark and tells you where the program came from and how long ago, so you can judge in seconds.",
        innocent: "Small tools and games from independent developers are often unsigned. If you just downloaded it on purpose from a site you trust, it is likely fine.",
        todo: "Did you download this on purpose, from the site shown? If not \u{2014} or if it came from a chat link, a paste site or a raw address \u{2014} cut its connections and scan the file.",
        actions: &[Act::CheckLocation, Act::ScanFile, Act::Kick, Act::BlockIp, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["signed", "impostor"],
        technical: "T1204.002 (User Execution: Malicious File). Reads the file's :Zone.Identifier stream (ZoneId \u{2265} 3) on the background verifier; only the host of the URL is shown. Base severity 55; +10 arrived within the hour; +10 user-writable folder; +10 served from a raw IP, chat attachment, paste site, raw code host, file drop, tunnel or dynamic-DNS name; +5 restricted zone (max 85). Signed downloads never alert. Reported once per file. Limitation: archivers that don't copy the mark, and files from USB or network shares, carry none.",
        aliases: &["mark of the web", "motw", "zone.identifier", "fresh download"], ..BLANK
    },
    GuideEntry {
        id: "browser-debug", term: "BROWSER-DEBUG", name: "Something reached into your browser",
        category: Category::Detection, concern: Concern::High,
        plain: "A program connected to your browser's remote-debugging port \u{2014} the way cookie stealers read your logged-in sessions.",
        means: "Browsers encrypt their cookies so other programs can't just read the file. So stealers now start the browser with its debugging switch on and connect to it over this computer's own loopback address, then ask it for every logged-in session. A normal browser never accepts local connections like this, so when one does and a program that isn't a developer tool is on the other end, that's the tell.",
        innocent: "Browser automation (Selenium, Playwright, Puppeteer), web developers' debuggers and some testing tools.",
        todo: "If you aren't running a developer tool, freeze the program, close the browser, and change the passwords of sites you're logged into \u{2014} starting with email.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["web-service", "downloaded"],
        technical: "T1539 (Steal Web Session Cookie). From the connection table alone: a loopback connection shows as the browser's side (accepted = inbound on its debug port) and the client's side (dialling that port); pairing them names both. Signed automation tools (chromedriver, node, python, IDE debuggers) and the browser's own children are a quiet note (40); anything else is loud (80, 90 unsigned). Once per program + port per session.",
        aliases: &["remote debugging", "cookie theft", "devtools", "session hijack"], ..BLANK
    },
    GuideEntry {
        id: "browser-secrets", term: "BROWSER-SECRETS", name: "Something read your browser's passwords",
        category: Category::Detection, concern: Concern::High,
        plain: "A program other than your browser opened the files where the browser keeps your saved passwords, cookies (logged-in sessions), cards or the key that unlocks them.",
        means: "The most common kind of malware today is a password stealer: it copies these files and the key that unlocks them, sends them away, and deletes itself \u{2014} often within seconds. Nothing but the browser itself (and its updater, Windows' search indexer or Defender) has a reason to open them. ThoughtSlayer notices who opens them, even a program that exits at once.",
        innocent: "Importing passwords into a password manager or another browser, a backup program copying your whole profile, or a browser-cleaning tool.",
        todo: "If you didn't just import passwords or run a backup: freeze the program, disconnect from the internet, then from a clean device change your email password first, then banking and everything else; sign out of all sessions where the site offers it.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["browser-debug", "web-service", "downloaded"],
        technical: "T1555.003 (Credentials from Web Browsers); also T1539. Kernel-File ETW (its own session; Create events filtered in the callback on the raw UTF-16 name, no allocation for non-matches): Chromium Local State / Login Data / Cookies / Web Data under \\User Data\\ (Opera Software), Gecko logins.json / key4.db / cookies.sqlite under \\Profiles\\. A look at a file's details only (GetFileAttributes: FILE_OPEN + FILE_OPEN_REPARSE_POINT, share all) is not a read and isn't counted. An opener that exits before it can be read is named from its Kernel-Process start event. Allowed: the browser whose <vendor>\\<product> folder holds the profile, signed known browsers (imports), signed helpers from the same vendor folder, Windows Search, Defender, a few backup tools, your rules. Others: 60 signed, 85 unsigned / user-writable folder / fresh download / unverifiable, 90 impostor; +5 key together with what it unlocks; +10 also online. Grouped over 3 s, once per program + browser per session. Needs Administrator.",
        aliases: &["password stealer", "infostealer", "cookie theft", "login data", "credential theft", "stealer"], ..BLANK
    },
    GuideEntry {
        id: "sideload", term: "SIDELOAD", name: "A signed program running someone else's code",
        category: Category::Detection, concern: Concern::High,
        plain: "A signed program is online while running an unsigned DLL from its own folder that is named like a Windows file \u{2014} the way attackers borrow a trusted program's name.",
        means: "Windows looks for a program's DLLs in its own folder before its system folder. Attackers copy a genuine, signed program somewhere you can write (Downloads, AppData), put their own version.dll or winhttp.dll beside it, and start it: the signed program loads their code, and everything it does on the network carries the trusted name.",
        innocent: "Portable or self-built tools sometimes carry their own copy of a Windows runtime; an unsigned copy of a common runtime (VC++, UCRT, d3dcompiler, Vulkan) is only a quiet note.",
        todo: "Look at the named DLL's folder. If you didn't put that program there, freeze it, block its connections and scan the folder.",
        actions: &[Act::CheckLocation, Act::ScanFile, Act::BlockIp, Act::EndProcess, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["signed", "impostor", "masquerade"],
        technical: "T1574.002 (DLL Side-Loading). When a signed program in a user-writable folder first reaches the internet, its modules are read (K32EnumProcessModulesEx, background thread). Fires for a module in the program's own folder tree whose name also exists in System32 and that has no embedded, catalog or package signature: 85, or 50 for app-local runtimes. Once per module per session.",
        aliases: &["dll sideloading", "dll hijack", "search order hijacking", "side-loading"], ..BLANK
    },
    GuideEntry {
        id: "probation", term: "NEW PROGRAM", name: "A new program's first 10 minutes",
        category: Category::System,
        plain: "When a program ThoughtSlayer has never seen before goes online and it is unsigned or freshly downloaded, its first ten minutes are written up as one card.",
        means: "A new program is the moment worth watching \u{2014} but an alert for every new program would be noise. So there is no alert: ThoughtSlayer quietly notes where it went (and what kind of network that is), how much it sent, what it started and whether anything flagged it, then shows it all on one card in ACTIONS.",
        todo: "Read the card. If it's what you expected, choose Keep watching. \"Zero-Trust from this\" turns what it did into a policy, so anything new it does later is flagged.",
        places: &[Place::Dashboard], related: &["downloaded", "zero-trust", "signed"],
        technical: "Opens when the identity ledger records a program name for the first time and the file is unsigned or has a Mark of the Web from the last week. Gathers PIDs (by path), ETW bytes, children (programs whose parent chain includes it), destinations from the connection log and live rows (host, owner, network kind, country, ports) and detections naming it. Window 10 min; \u{2264} 32 open; cards persisted in data/probation.json (\u{2264} 100). Real detections during probation alert as usual.",
        aliases: &["probation", "new program", "first run"], ..BLANK
    },
    GuideEntry {
        id: "staging", term: "STAGING", name: "Packed before it was sent",
        category: Category::Detection, concern: Concern::Medium,
        plain: "The program that uploaded a lot of data had just made a new archive (a .zip, .7z, .rar\u{2026}) in a temporary or app-data folder.",
        means: "Stealers collect what they take into one archive before sending it \u{2014} it's smaller and it's one file. On its own an archive means nothing (installers and backups make them all day), so STAGING never raises an alert: it only strengthens an upload finding (EXFIL) by the same program, and joins the incident's story.",
        innocent: "Uploading a zip you just made on purpose, backup and sync tools, and log collectors that zip before they send.",
        todo: "Read the upload finding it's attached to. If you didn't just send an archive, look at the archive's folder and at the program that made it.",
        actions: &[Act::CheckLocation, Act::OpenIncidents, Act::Inspect],
        places: &[Place::Incidents], related: &["exfil", "browser-secrets"],
        technical: "T1560.001 (Archive via Utility). Kernel-File CreateNewFile events (the file sensor, Administrator) for .zip/.7z/.rar/.tar/.gz/.cab in Temp, app-data, Downloads or Users\\Public go into a 256-entry ring. When EXFIL fires for the same process within 10 minutes of it creating one: +15 severity and the detail names the archive; a STAGING signal is recorded for correlation only (no alert, no case).",
        aliases: &["archive", "zip", "staging", "collection"], ..BLANK
    },
    GuideEntry {
        id: "usb-run", term: "USB-RUN", name: "A program from a USB stick went online",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program running straight from a USB stick (or another removable drive) just connected to the internet.",
        means: "Hardly anyone runs programs from a stick any more, and one that reaches the internet is rarer still. It's how worms that spread from stick to stick announce themselves, and how a \"found USB drive\" attack gets in. Unsigned ones are the worrying kind; signed portable apps are a note.",
        innocent: "A portable app you keep on a stick on purpose (a portable browser, a game launcher, an admin toolkit).",
        todo: "If you didn't start it: freeze it, unplug the stick, and scan the stick on a computer you don't care about. Never run programs from a stick you found.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["downloaded", "signed"],
        technical: "T1091 (Replication Through Removable Media). On a program's first public outbound connection, GetDriveTypeW of its drive (DRIVE_REMOVABLE; cached per letter for a minute). 70 unsigned, 45 signed. Once per program path per session. USB hard drives report as fixed disks and are not counted.",
        aliases: &["usb", "removable", "usb stick", "flash drive", "thumb drive", "portable app"], ..BLANK
    },
    GuideEntry {
        id: "persist-net", term: "PERSIST+NET", name: "Set itself to start with Windows, then called out",
        category: Category::Detection, concern: Concern::High,
        plain: "A program you haven't known long added itself to what starts with Windows, and within minutes it connected to the internet.",
        means: "Malware's first two moves: make sure it survives a restart, then report to its owner. Either alone is ordinary \u{2014} installers add startup entries, and everything talks to the internet. Together, for an unsigned or freshly downloaded program, or one in a folder anything can write to, they are the pattern.",
        innocent: "A small tool you installed yourself that starts with Windows and checks for updates (especially your own builds, or portable apps). If it's yours, dismiss it; after three times ThoughtSlayer offers to stop asking.",
        todo: "If you didn't install it: remove it from startup (undoable), freeze the program, check where its file came from, and scan it.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["downloaded", "impostor", "sideload"],
        technical: "T1547.001 (Run keys, Startup folder), T1543.003 (service), T1053.005 (scheduled task). Watched with change notifications (no polling): HKCU/HKLM Run and RunOnce (+ WOW6432Node), HKLM Services (Win32 services; ServiceDll for shared svchost), both Startup folders (shortcut targets from their LinkInfo), and scheduled tasks when running as Administrator. A persisted baseline (data/persistence.json) means only new or changed entries are judged; entries that only became visible because the view widened are learned silently. Interesting = unsigned, fresh download, impostor, a script host running something from a user-writable folder or an encoded / web command, or a user-writable folder (for signed programs only while their identity is new). Raised when that program also made a public outbound connection within 10 minutes of the entry appearing: 85 unsigned / fresh / impostor, else 75. Every new entry is noted in NEW TODAY.",
        aliases: &["persistence", "run key", "startup", "autorun", "scheduled task", "service install"], ..BLANK
    },
    GuideEntry {
        id: "listening", term: "LISTENING", name: "Listening or watching while you weren't there",
        category: Category::Detection, concern: Concern::Critical,
        plain: "A program with no window on screen, that you haven't used for minutes, is using your microphone or camera and sending data out.",
        means: "Stalkerware and remote-access trojans turn on the microphone or camera quietly and upload what they capture. Windows records which program uses them and when; ThoughtSlayer reads that record the moment it changes, and raises LISTENING only when the program is hidden, untouched and uploading at the same time.",
        innocent: "A call or stream you left running with its window closed to the tray, a baby monitor or security-camera app, or a recording tool you set up to run on its own.",
        todo: "If you don't know why it's recording: freeze it (that stops the capture at once), cover the camera, and check where the program came from. If someone else has used your computer, assume they installed it.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["exfil", "remote-control", "downloaded"],
        technical: "T1123 (Audio Capture) / T1125 (Video Capture). Reads HKCU/HKLM \\CapabilityAccessManager\\ConsentStore\\{microphone,webcam} (NonPackaged\\<path with # for \\> and package families; LastUsedTimeStart/Stop FILETIMEs; in use while Stop is 0 or older than Start) on RegNotifyChangeKeyValue \u{2014} no polling while nothing is in use; entries of programs no longer running are ignored. LISTENING needs all of: in use; the same program sending \u{2265} 20 KB/s over 10 s (ETW; voice calls send less); no visible titled window; no input from you to it for 5 min; not a signed call/streaming app (unsigned or freshly downloaded ones get no pass). 80, 90 unsigned or fresh download. Once per program per capture. The status-bar MIC/CAM chip shows every use, without an alert.",
        aliases: &["microphone", "camera", "webcam", "stalkerware", "spyware", "recording", "mic"], ..BLANK
    },
    GuideEntry {
        id: "clipper", term: "CLIPPER", name: "Your copied wallet address was swapped",
        category: Category::Detection, concern: Concern::Critical,
        plain: "You copied a cryptocurrency address and, a moment later, a program in the background replaced it with a different address of the same kind.",
        means: "\"Clipper\" malware sits quietly and watches the clipboard. The instant you copy a wallet address it puts the attacker's in its place, hoping you paste without checking every character \u{2014} and a payment can't be taken back. ThoughtSlayer watches for exactly that swap: a different address of the same kind, within two seconds, written by a program that isn't the one you're using.",
        innocent: "A clipboard manager or a remote-desktop clipboard putting back an older address you picked, or a tool that rewrites addresses on purpose. If it's your clipboard tool, answer \"It's my clipboard tool\".",
        todo: "Don't paste. Freeze the program, copy the address again from the real source and compare every character before paying. Then scan the computer: clippers usually come with a password stealer.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["browser-secrets", "downloaded", "impostor"],
        technical: "T1115 (Clipboard Data). A clipboard listener (AddClipboardFormatListener on a message-only window, event-driven) reads text \u{2264} 128 characters after each change and keeps listening 150 ms, so a millisecond swap shows as first \u{2260} final. Shapes: bech32/bech32m (checksummed) and base58check Bitcoin, 0x+40-hex EVM, base58check TRON, 95-char Monero, 32-byte base58 Solana (only against Solana). Fires on a different address of the same kind within 2 s from a writer that isn't the foreground program (or has no owner) and isn't a clipboard tool (history, sync, RDP/VM bridge, managers): 90; several writes in one burst ending in a background program's address, the original never readable: 70. Only the kind, a hash and a shortened form are kept; the full address you meant is held in memory at most 60 s for \"copy it back\". Nothing is logged or saved.",
        aliases: &["clipboard hijack", "crypto clipper", "wallet swap", "clipboard", "address swap"], ..BLANK
    },
    GuideEntry {
        id: "paste-trap", term: "PASTE-TRAP", name: "A web page put a command on your clipboard",
        category: Category::Detection, concern: Concern::Critical,
        plain: "Your browser put a command on the clipboard that would fetch or unscramble code and run it.",
        means: "Fake \"prove you are human\" and \"fix this error\" pages copy a command for you and ask you to paste it into the Run box, a terminal or the address bar. Nothing is on your computer yet; pasting it is what installs the malware.",
        innocent: "A software site's own install command that you copied on purpose, from a site you trust.",
        todo: "Don't paste it. Clear the clipboard and close the page. If you already pasted it, run a full antivirus scan and change your passwords from another device.",
        actions: &[Act::ScanFile, Act::CheckLocation, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["downloaded", "clipper"],
        technical: "T1204.004 (Malicious Copy and Paste). Judged when a browser writes the clipboard: the line starts with a program that runs things, and it fetches or decodes code and runs it. The text is checked and dropped; it is never saved or logged.",
        aliases: &["clickfix", "filefix", "fake captcha", "paste attack"], ..BLANK
    },
    GuideEntry {
        id: "muzzled", term: "MUZZLED", name: "Security software is cut off from the network",
        category: Category::Detection, concern: Concern::Critical,
        plain: "A Windows filter stops a security program (or ThoughtSlayer) from connecting out. It keeps running and looks healthy, but it can't report or update.",
        means: "Attackers who already have Administrator rights use tools such as EDRSilencer to add such filters: nothing is stopped or uninstalled, so nothing looks wrong, while the alarms never leave this PC.",
        innocent: "A firewall rule you or your IT department made on purpose, for example to keep a product from uploading samples.",
        todo: "If you didn't make it, treat this PC as taken over: disconnect it, scan it from outside Windows and change passwords from another device. The filter's name and who added it are in the alert. A Windows Firewall rule can be removed in Windows Defender Firewall with Advanced Security (Outbound Rules); another filter needs an administrator tool (netsh wfp show filters names it).",
        actions: &[],
        places: &[Place::Alerts, Place::Incidents], related: &["elevated", "block"],
        technical: "T1562.004 (Impair Defenses). Every two minutes, with Administrator rights, ThoughtSlayer reads the Windows Filtering Platform's filters and names enabled block filters on the connect layers whose application condition is a known security product or this app. Its own filters are left out, as is Windows Service Hardening limiting a service's own account. A block that names no program (by account, address or port only) is not seen. Read-only: nothing is added or removed.",
        aliases: &["edrsilencer", "edr silencer", "silenced antivirus", "blocked defender", "wfp filter"], ..BLANK
    },
    GuideEntry {
        id: "remote-control", term: "REMOTE-CONTROL", name: "Someone can see and use this computer",
        category: Category::Detection, concern: Concern::Critical,
        plain: "A remote-control program (AnyDesk, TeamViewer, Quick Assist\u{2026}) is sending this computer's screen to someone, and you haven't told ThoughtSlayer that you started it.",
        means: "The most common way people lose money to a scam: a caller, an email or a pop-up says your computer or bank account has a problem and talks you into installing a remote-control program \u{2014} then the \"technician\" uses your computer while you watch, logs in to your bank and moves your money. The programs themselves are legitimate, so nothing else flags them. ThoughtSlayer notices when one starts sending your screen out and asks you.",
        innocent: "Your workplace IT, a family member helping you, or a support session you booked yourself. Answer \"I started this\" and that program stays quiet (a rule you can see and remove in ACTIONS \u{2192} TOOLS \u{2192} TUNING).",
        todo: "If someone phoned or messaged you, or a pop-up told you to call a number: end it now (END IT freezes the program, which cuts the session), don't log in to your bank while they're connected, and if you shared any bank or card details, call your bank on the number printed on your card. Microsoft, banks and the police never ask you to install these.",
        actions: &[Act::EndProcess, Act::Inspect, Act::CheckLocation],
        places: &[Place::Alerts, Place::Incidents], related: &["downloaded", "exfil", "signed"],
        technical: "T1219 (Remote Access Software). Tools by file name (download copies such as \"AnyDesk (1).exe\" included) or by their vendor's signature, so renamed copies count. A session on this side = the tool sends \u{2265} 20 KB/s averaged over 20 s with \u{2265} 10 active seconds and 1.5\u{00d7} more sent than received (ETW Kernel-Network bytes, all of the tool's processes), or someone connects straight into it. Controlling someone else's computer receives the stream instead, so it never fires. Raised every session until you answer \"I started this\" (a tuning rule for the program + its publisher); after that only a copy downloaded or first seen after your answer asks again. The stream test needs ETW. Session history: data/remote_sessions.json.",
        aliases: &["tech support scam", "anydesk", "teamviewer", "quick assist", "screenconnect", "remote access", "remote desktop scam"], ..BLANK
    },
    GuideEntry {
        id: "web-service", term: "WEB-SERVICE", name: "Program using a service thieves use",
        category: Category::Detection, concern: Concern::Medium,
        plain: "A program that isn't a browser or the service's own app looked up a service that stolen data is often sent through: a Telegram bot, a Discord webhook, a paste site, a file drop, a tunnel or a public blockchain node.",
        means: "Password and cookie stealers rarely run their own servers \u{2014} they post what they take to a Telegram bot or a Discord webhook, fetch their next stage from a paste site, or phone home through a free tunnel. Those services are ordinary for their own apps and your browser; for an unknown program they are a classic tell. Unsigned programs raise an alert; signed ones are only noted.",
        innocent: "Chat bots and game tools you installed on purpose, developer scripts (including crypto projects talking to a blockchain node), and apps that post to Discord.",
        todo: "If you don't recognise the program, freeze it and check where its file came from. If you do, it's likely fine.",
        actions: &[Act::EndProcess, Act::CheckLocation, Act::ScanFile, Act::Inspect],
        places: &[Place::Alerts, Place::Incidents], related: &["downloaded", "exfil", "dns"],
        technical: "T1567 (Exfiltration Over Web Service); also T1102, T1572. Matched from DNS-Client ETW (which process looked up which name) against ~40 service suffixes, each with its own apps; browsers are always owners. Unsigned non-owners alert (Telegram bot 70, tunnels 65, webhooks/file drops 60, paste 55, dynamic DNS 50, raw code 45; +15 unsigned, +10 fresh download). Once per program + service per session. Lookups made before a program's signature is known wait for it.",
        aliases: &["telegram bot", "discord webhook", "pastebin", "ngrok", "tunnel", "web service"], ..BLANK
    },
    GuideEntry {
        id: "roads-out", term: "ROADS-OUT", name: "Where all your traffic goes",
        category: Category::Detection, concern: Concern::High,
        plain: "One of the few settings that decide where ALL your traffic goes changed: the hosts file, the proxy, the DNS servers, or the router's hardware address.",
        means: "Most detections judge one connection. These settings redirect every connection at once, which is why malware and eavesdroppers change them: point your bank's name somewhere else, send your web traffic through their proxy, answer your name lookups, or pretend to be your router (ARP poisoning). ThoughtSlayer learns each one and tells you, once, what changed \u{2014} before and after.",
        innocent: "Ad-blockers and privacy tools add hosts entries; developer tools (Fiddler, Burp) set a proxy on this computer; changing DNS to 1.1.1.1 yourself; a new router; a VPN.",
        todo: "Did you (or a tool you installed) just change this? If yes, nothing to do \u{2014} it's now the new normal. If not, undo the change (the alert says what it was before) and scan the machine; for a router change on a network you don't control, disconnect.",
        actions: &[Act::Inspect, Act::ScanFile, Act::UpdateLists],
        places: &[Place::Alerts, Place::Dashboard], related: &["dns", "lan-device"],
        technical: "T1557 (Adversary-in-the-Middle). Watched without polling: RegNotifyChangeKeyValue (HKCU Internet Settings), a change handle on drivers\\etc, NotifyAddrChange/NotifyRouteChange; 5-minute safety re-read. Gateway MAC from the LAN neighbor poll; only a change within one attachment to a network counts (a different network with the same router address is learned, not flagged). Hosts: security/update domains 80, public redirects 70, local 30, ad-block lines 25. Proxy 70 (50 on this computer), machine-wide WinHTTP 65, DNS servers 65, router hardware 70 (85 if it also answers as another device). data/netpath.json.",
        aliases: &["hosts file", "proxy", "arp poisoning", "arp spoofing", "dns hijack", "gateway", "roads out"], ..BLANK
    },

    // ── Defenses & your controls ──
    GuideEntry {
        id: "freeze", term: "FREEZE / THAW", name: "Pause a program and cut it off",
        category: Category::Defense,
        plain: "FREEZE pauses a program and cuts it off from the network; THAW undoes both. Nothing is lost.",
        means: "Ending a program is final \u{2014} unsaved work and the evidence in its memory go with it. Freezing stops it just as surely but can be undone: the program is paused where it stands, and a block stops all of its traffic in and out. It thaws by itself after the time you pick (10 minutes, 30 minutes, 2 hours, or when you say), so a forgotten freeze can't lock you out of something you need. If you quit ThoughtSlayer while something is frozen, it asks what to do.",
        todo: "Freeze anything you don't recognise while you look into it. Thaw it if it turns out fine; end it if it doesn't.",
        actions: &[Act::EndProcess, Act::Inspect], places: &[Place::Monitor],
        related: &["deception", "block"],
        technical: "NtSuspendProcess / NtResumeProcess (ntdll, looked up at run time) + two filtering-platform blocks scoped to the program's file (ThoughtSlayer_jail_\u{2026}_in/_out). Protected Windows programs, PID \u{2264} 4 and ThoughtSlayer itself are refused; a PID is only thawed if it is still the same process (start time). The jail needs Administrator; suspending your own programs doesn't. data/frozen.json.",
        aliases: &["freeze", "thaw", "suspend", "network jail", "frozen"], ..BLANK
    },
    GuideEntry {
        id: "deception", term: "DECEPTION", name: "Decoys and bait",
        category: Category::Defense,
        plain: "Fake services and names ThoughtSlayer can set out as bait. Nothing legitimate touches them, so any touch is a strong warning.",
        means: "Arming opens decoy ports (remote desktop, file sharing, databases\u{2026}) that accept and immediately close connections, and creates canary names. It's off by default because opening ports changes how your machine looks on the network.",
        todo: "Arm it from the DEFENSES card; disarm any time.",
        actions: &[Act::ArmDeception], places: &[Place::Dashboard], related: &["tripwire", "canary"],
        technical: "data/deception_config.json: enabled, ports, auto_block, canary_names, canary_files.",
        aliases: &["decoy", "honeyports", "deception armed"], ..BLANK
    },
    GuideEntry {
        id: "soar", term: "SOAR", name: "Automatic responses",
        category: Category::Defense,
        plain: "Rules you set for automatic reactions \u{2014} block, stop a program, or notify \u{2014} when a detection matches.",
        means: "Off until you arm it, and every shipped playbook starts in dry-run: it only writes down what it would have done. Protected Windows processes are never stopped, and every real action is logged to data/soar_audit.log.",
        todo: "Read what the playbooks would do in dry-run before arming them for real.",
        places: &[Place::Dashboard], related: &["incident"],
        technical: "Playbooks in data/playbooks.json match detections by tag (e.g. \"DIRECT-IP\") and minimum severity.",
        aliases: &["playbook", "playbooks", "dry-run", "automation"], ..BLANK
    },
    GuideEntry {
        id: "zero-trust", term: "ZERO-TRUST", name: "Per-program allow-lists",
        category: Category::Defense,
        plain: "You decide exactly where a program may connect. MONITOR flags anything else; ENFORCE also blocks it, for that program only.",
        means: "Build a list from what a program already does (POLICY \u{2192} Create policy), watch it in MONITOR, then switch to ENFORCE. Your local network is never blocked.",
        todo: "Start in MONITOR; switch to ENFORCE once nothing unexpected shows up.",
        actions: &[Act::ReviewPolicy, Act::AllowForApp], places: &[Place::Policy], related: &["policy"],
        aliases: &["monitor", "enforce", "allow-list", "default-deny"], ..BLANK
    },
    GuideEntry {
        id: "block", term: "BLOCK IP", name: "Block an address",
        category: Category::Defense,
        plain: "Stops everything on this computer talking to that address (or, for Zero-Trust, only that one program). Your own blocks stay until you lift them; the ones ThoughtSlayer makes by itself end when it closes.",
        means: "Fully reversible: ALERTS \u{2192} FIREWALL lists every rule ThoughtSlayer made, with unblock buttons. Needs Administrator.",
        actions: &[Act::BlockIp, Act::Unblock], places: &[Place::Alerts], related: &["kick", "elevated"],
        aliases: &["block", "unblock", "firewall"], ..BLANK
    },
    GuideEntry {
        id: "kick", term: "KICK", name: "Cut a connection",
        category: Category::Defense,
        plain: "Immediately cuts one live connection. The program can reconnect unless you also block the address.",
        actions: &[Act::Kick], places: &[Place::Monitor], related: &["block"],
        technical: "SetTcpEntry(DELETE_TCB) \u{2014} needs Administrator.",
        aliases: &["kick connection", "kick & block"], ..BLANK
    },
    GuideEntry {
        id: "lists", term: "UPDATE LISTS", name: "Threat lists",
        category: Category::Defense,
        plain: "Refreshes the public blocklists \u{2014} a plain download from the list publishers, and only when you ask.",
        means: "Automatic refresh is off unless you turn it on in data/auto_update.json. Nothing about you is sent. Apart from the downloads you start (this and the GeoIP update), ThoughtSlayer's only network use is asking your usual DNS server for the names of addresses you're already connected to, which you can turn off in ACTIONS \u{2192} TOOLS.",
        actions: &[Act::UpdateLists], places: &[Place::Dashboard], related: &["intel"],
        aliases: &["blocklists", "reload intel", "update"], ..BLANK
    },
    GuideEntry {
        id: "friends-list", term: "MARK FRIEND / FOE", name: "Your own verdicts",
        category: Category::Defense,
        plain: "Your marks override everything ThoughtSlayer decides, and they're remembered.",
        actions: &[Act::MarkFriend, Act::MarkFoe], places: &[Place::Monitor, Place::Alerts],
        related: &["friend", "foe"],
        technical: "Stored in data/friends.json. \"user foe list\" / \"user foe CIDR\" in a reason means your own mark.",
        aliases: &["user foe list", "user foe cidr", "marked", "friends"], ..BLANK
    },

    // ── Network basics ──
    GuideEntry {
        id: "ip-address", term: "IP ADDRESS", name: "Address",
        category: Category::Network,
        plain: "The number that identifies a computer on a network \u{2014} like a phone number for machines.",
        means: "REMOTE ADDRESS is the other end of the connection; LOCAL ADDRESS is this computer's side. IPv4 looks like 142.250.72.14, IPv6 like 2607:f8b0:4004::200e.",
        places: &[Place::Monitor], related: &["local-network", "port", "hostname"],
        aliases: &["remote address", "local address", "ip", "ipv4", "ipv6"], ..BLANK
    },
    GuideEntry {
        id: "local-network", term: "LAN / LOOPBACK", name: "Your own network",
        category: Category::Network,
        plain: "Addresses like 192.168.x.x or 10.x.x.x stay inside your home or office network; 127.0.0.1 is the computer talking to itself.",
        means: "They never reach the internet, so ThoughtSlayer treats them as FRIEND and never blocks them in Zero-Trust.",
        related: &["friend", "lateral"],
        aliases: &["lan", "private", "loopback", "127.0.0.1", "::1", "local"], ..BLANK
    },
    GuideEntry {
        id: "port", term: "PORT", name: "Numbered door",
        category: Category::Network,
        plain: "A numbered door on a computer. One address offers many services, each on its own door \u{2014} 443 is secure web, 53 is name lookups.",
        means: "R.PORT is the door on the other computer; L.PORT is the door on yours (usually a random high number for connections you start).",
        places: &[Place::Monitor], related: &["baseline", "scan"],
        aliases: &["r.port", "l.port", "remote port", "local port"], ..BLANK
    },
    GuideEntry {
        id: "exposure", term: "EXPOSURE", name: "Open doors on this PC",
        category: Category::Network,
        plain: "Ports on this computer where programs wait for others to connect \u{2014} and how far each one reaches: every network, one network, or only this PC.",
        means: "A connection is a conversation; an open port is a door. ALL NETWORKS means any network you join (home, work, caf\u{e9} Wi-Fi) can knock; THIS PC ONLY means nothing outside can. Windows Firewall still decides who actually gets in, per program and network type.",
        innocent: "Windows always keeps a few doors open: file sharing (445), remote procedure calls (135), device discovery (1900, 5353, 5355). Games, chat and media apps open their own.",
        todo: "Look at doors marked REMOTE on ALL NETWORKS. If you don't use one, right-click it in EXPOSURE and close it to other computers \u{2014} on public networks only, or everywhere. It's a Windows Firewall rule: nothing on this PC is turned off, and it's undoable from HISTORY.",
        places: &[Place::Exposure], related: &["port", "tcp-udp"],
        technical: "TCP LISTEN sockets from GetExtendedTcpTable (IPv4 + IPv6) and UDP endpoints below the ephemeral range (49152); reach is read from the bound address. Nothing is probed.",
        aliases: &["open port", "open ports", "attack surface", "inbound", "listening ports"], ..BLANK
    },
    GuideEntry {
        id: "tcp-udp", term: "TCP / UDP", name: "Two ways to send data",
        category: Category::Network,
        plain: "TCP is a conversation with a clear start and end (web, email); UDP just sends messages (games, voice calls, name lookups).",
        means: "UDP rows show \"(listening)\" because UDP has no fixed partner to show.",
        related: &["state-udp"], aliases: &["tcp", "udp", "protocol"], ..BLANK
    },
    GuideEntry {
        id: "dns", term: "DNS", name: "Name lookups",
        category: Category::Network,
        plain: "The internet's phone book: it turns names like example.com into addresses.",
        means: "Almost every connection starts with one. With ETW, ThoughtSlayer sees which program looked up which name \u{2014} the basis of DIRECT-IP, DGA, CANARY and DNS-EXFIL.",
        related: &["hostname", "direct-ip", "dga", "etw"],
        aliases: &["name lookup", "resolve", "nxdomain"], ..BLANK
    },
    GuideEntry {
        id: "hostname", term: "HOSTNAME", name: "Name behind an address",
        category: Category::Network,
        plain: "The name behind an address, when one is known \u{2014} from the lookup the program made, or a reverse lookup.",
        means: "A reverse lookup asks your DNS server for the name, and the question can reach whoever owns the address. You can turn reverse lookups off in ACTIONS \u{2192} TOOLS; names that programs looked up themselves still show.",
        related: &["dns"], aliases: &["reverse dns", "ptr", "domain", "hostname lookups"], ..BLANK
    },
    GuideEntry {
        id: "asn", term: "ORG / ASN", name: "Who runs the network",
        category: Category::Network,
        plain: "The organisation that operates the network an address belongs to \u{2014} for example AS15169 Google LLC.",
        means: "It tells you whose network it is, not necessarily who you're talking to: one cloud provider hosts thousands of customers. The small tag in front is the network's kind \u{2014} CDN, CLOUD (a big platform's own data centre), HOSTING (a server anyone can rent), HOME, MOBILE, EDU or VPN \u{2014} a best guess from the owner's name, made offline.",
        technical: "Tags: a table of well-known AS numbers first, then words in the owner's name. Only an unsigned program is marked down for a rented server (\u{2212}10) or a home connection (\u{2212}20); browsers, calls, games and peer-to-peer apps get a neutral note.",
        places: &[Place::Monitor, Place::Map], related: &["asn-drop", "anomaly"],
        aliases: &["asn", "org", "autonomous system"], ..BLANK
    },
    GuideEntry {
        id: "geo", term: "COUNTRY / LOCATION", name: "Where an address is",
        category: Category::Network,
        plain: "A best guess of where an address is, from an offline database. \"\u{2248} country-only\" means only the country is known, so it's drawn at the country's centre.",
        places: &[Place::Monitor, Place::Map], related: &["asn"],
        aliases: &["geo", "geoip", "country", "approximate", "country-only"], ..BLANK
    },
    GuideEntry {
        id: "process", term: "PROCESS / PID", name: "Running program",
        category: Category::Network,
        plain: "A running program. The PID is its temporary ID number.",
        means: "\"<exited>\" means the program ended before ThoughtSlayer read its name. \"PID:1234\" means it is running but Windows wouldn't say which file it is (common without Administrator). \"System Idle\" (PID 0) holds recently closed connections; \"System\" (PID 4) is Windows itself.",
        places: &[Place::Monitor], related: &["signed", "elevated"],
        aliases: &["pid", "program", "<exited>", "system idle"], ..BLANK
    },
    GuideEntry {
        id: "signed", term: "SIGNED / UNSIGNED", name: "Digital signature",
        category: Category::Network,
        plain: "Publishers sign their programs so Windows can prove who made them and that nobody changed them.",
        means: "Unsigned isn't bad on its own \u{2014} many small tools are unsigned \u{2014} but Windows system files and big-name software always are. \"verifying\u{2026}\" means the check is still running in the background. Microsoft Store apps are signed as a whole package rather than file by file, so they read \"Publisher (Store package)\"; a sideloaded package says so.",
        technical: "Three checks in order: the file's own signature, a Windows security catalog, then \u{2014} only for a file inside a package folder Windows itself reports as installed \u{2014} the package's origin (Store, Windows, business or developer-signed) and publisher.",
        related: &["masquerade", "binary-swap"],
        aliases: &["signer", "unsigned", "signature", "publisher", "verifying"], ..BLANK
    },
    GuideEntry {
        id: "inbound", term: "INBOUND / OUTBOUND", name: "Who started it",
        category: Category::Network,
        plain: "Outbound: a program here started the connection. Inbound: someone else connected to a program here that was waiting for them.",
        related: &["state-listen"], aliases: &["inbound", "outbound", "direction"], ..BLANK
    },

    // ── Connection states ──
    GuideEntry {
        id: "state", term: "STATE", name: "Connection state",
        category: Category::State,
        plain: "Where a connection is in its life: connecting, connected, or closing down.",
        places: &[Place::Monitor], related: &["state-established", "state-time-wait", "state-close-wait"],
        ..BLANK
    },
    GuideEntry {
        id: "state-established", term: "ESTABLISHED", name: "Connected",
        category: Category::State,
        plain: "Connected \u{2014} data can flow both ways right now.",
        aliases: &["est"], ..BLANK
    },
    GuideEntry {
        id: "state-syn-sent", term: "SYN_SENT", name: "Trying to connect",
        category: Category::State,
        plain: "Trying to connect and waiting for the other side to answer.",
        means: "Many stuck here at once can mean the other side is down \u{2014} or that a program is probing lots of addresses.",
        related: &["scan"], aliases: &["syn"], ..BLANK
    },
    GuideEntry {
        id: "state-syn-recv", term: "SYN_RECV", name: "Being connected to",
        category: Category::State,
        plain: "Someone is connecting in, and the handshake isn't finished yet.",
        aliases: &["syn_received"], ..BLANK
    },
    GuideEntry {
        id: "state-fin-wait", term: "FIN_WAIT", name: "Hanging up",
        category: Category::State,
        plain: "This side hung up and is waiting for the other side to finish.",
        aliases: &["fin_wait1", "fin_wait2"], ..BLANK
    },
    GuideEntry {
        id: "state-close-wait", term: "CLOSE_WAIT", name: "Other side hung up",
        category: Category::State,
        plain: "The other side hung up; the program here hasn't closed its end yet.",
        means: "A pile of these usually means a program with a bug, not an attack.",
        aliases: &["c-wait"], ..BLANK
    },
    GuideEntry {
        id: "state-closing", term: "CLOSING / LAST_ACK", name: "Final goodbye",
        category: Category::State,
        plain: "Both sides are saying goodbye; it will close in a moment.",
        aliases: &["closing", "last_ack"], ..BLANK
    },
    GuideEntry {
        id: "state-time-wait", term: "TIME_WAIT", name: "Recently closed",
        category: Category::State,
        plain: "Recently closed. Windows keeps it for about two minutes to catch stray packets \u{2014} completely normal.",
        means: "These belong to \"System Idle\" (PID 0) because the program has already let go.",
        aliases: &["t-wait"], ..BLANK
    },
    GuideEntry {
        id: "state-closed", term: "CLOSED", name: "Ended",
        category: Category::State,
        plain: "Ended. ThoughtSlayer keeps it on screen for 30 seconds so you can see it.",
        ..BLANK
    },
    GuideEntry {
        id: "state-listen", term: "LISTEN", name: "Waiting for visitors",
        category: Category::State,
        plain: "A program waiting for others to connect to it, like a shop with its door open.",
        related: &["inbound"], ..BLANK
    },
    GuideEntry {
        id: "state-udp", term: "UDP (listening)", name: "Open message socket",
        category: Category::State,
        plain: "A program's open UDP socket \u{2014} ready to send or receive messages without a fixed partner.",
        related: &["tcp-udp"], aliases: &["(listening)"], ..BLANK
    },

    // ── ThoughtSlayer terms ──
    GuideEntry {
        id: "incident", term: "INCIDENT", name: "Related detections, grouped",
        category: Category::System, concern: Concern::Medium,
        plain: "Detections from the same program \u{2014} or the same family of programs \u{2014} within five minutes, grouped into one story.",
        means: "One alert might be noise; several different ones from the same place tell a story. Incidents are ranked so the most serious is on top.",
        todo: "Open the incident and read its steps from top to bottom.",
        actions: &[Act::OpenIncidents], places: &[Place::Incidents, Place::Dashboard],
        related: &["multistage", "severity", "attack-id"],
        aliases: &["incidents", "kill-chain", "chain"], ..BLANK
    },
    GuideEntry {
        id: "multistage", term: "MULTI-STAGE", name: "Several attack steps",
        category: Category::System, concern: Concern::High,
        plain: "An incident that includes two or more different kinds of attack technique \u{2014} much more likely to be real.",
        todo: "Look at it now; follow each step's Explain.",
        actions: &[Act::OpenIncidents], places: &[Place::Incidents, Place::Dashboard],
        related: &["incident"], aliases: &["multi-stage", "multistage"], ..BLANK
    },
    GuideEntry {
        id: "severity", term: "SEVERITY / SCORE", name: "How serious",
        category: Category::System,
        plain: "How serious ThoughtSlayer thinks something is. Incidents: LOW under 60, MEDIUM 60+, HIGH 120+, CRITICAL 200+.",
        means: "Each detection carries a 0\u{2013}100 severity. An incident adds its steps up, with a bonus for each extra kind of technique and each extra program involved.",
        related: &["incident"], aliases: &["critical", "high", "medium", "low", "score"], ..BLANK
    },
    GuideEntry {
        id: "attack-id", term: "ATT&CK ID", name: "Attack technique reference",
        category: Category::System,
        plain: "Codes like [T1071] point to MITRE ATT&CK, a public encyclopedia of attacker techniques.",
        means: "They let professionals look up exactly what kind of behaviour it is. You don't need them to act \u{2014} each detection's entry here explains it.",
        aliases: &["t1071", "technique", "mitre", "att&ck"], ..BLANK
    },
    GuideEntry {
        id: "signal", term: "SIGNALS", name: "Individual detections",
        category: Category::System,
        plain: "Every individual detection, recorded for grouping into incidents and for automatic responses. Alerts are the ones shown to you.",
        places: &[Place::Dashboard], related: &["incident", "soar"], aliases: &["signal"], ..BLANK
    },
    GuideEntry {
        id: "elevated", term: "ELEVATED", name: "Administrator rights",
        category: Category::System, concern: Concern::Low,
        plain: "Whether ThoughtSlayer runs as Administrator. Without it, it can watch but can't block, cut connections, or read every program's name.",
        todo: "For full protection, start ThoughtSlayer with \"Run as administrator\".",
        actions: &[Act::RunAsAdmin], places: &[Place::Dashboard], related: &["etw", "process"],
        aliases: &["not elevated", "administrator", "admin"], ..BLANK
    },
    GuideEntry {
        id: "etw", term: "ETW TELEMETRY", name: "Windows' own activity feed",
        category: Category::System,
        plain: "Windows' built-in event tracing. It tells ThoughtSlayer how much each connection sends and which program looked up which name \u{2014} all on this machine.",
        means: "DIRECT-IP, DGA, CANARY, EXFIL and DNS-EXFIL depend on it. It needs Administrator, or membership of the Performance Log Users group. A CANARY row reading \"unwatched\" means it isn't running.",
        related: &["dns", "elevated"], aliases: &["etw", "telemetry", "event tracing"], ..BLANK
    },
    GuideEntry {
        id: "learning", term: "LEARNING", name: "Learning habits first",
        category: Category::System,
        plain: "Some detectors first learn each program's habits and stay quiet until they have enough to compare against.",
        means: "That's why a fresh install is quiet at first. What they learn is kept in data/ so it carries over between restarts.",
        related: &["baseline", "anomaly", "direct-ip", "exfil"], aliases: &["trained", "baseline"], ..BLANK
    },
    GuideEntry {
        id: "posture", term: "SYSTEM STATUS", name: "Overall status",
        category: Category::System,
        plain: "The dashboard's one-line verdict: SECURE, ELEVATED RISK or THREAT ACTIVE.",
        means: "THREAT ACTIVE: there is a FOE connection or a multi-stage incident. ELEVATED RISK: there are incidents, or alerts raised by a detection that are still in the ALERTS list \u{2014} status and setup notes don't count. SECURE: neither. Clearing alerts you've reviewed brings it back to SECURE. The row of sensors under it says how much ThoughtSlayer can actually see: a green light is only as good as its sensors, so when one is off the verdict reads SECURE \u{00B7} PARTIAL VIEW and names what's missing.",
        todo: "If it isn't SECURE, open INCIDENTS or ALERTS \u{2014} or the ACTIONS page, which lists what needs you. If it says PARTIAL VIEW, hover the dim sensors to see how to turn them on.",
        places: &[Place::Dashboard], related: &["foe", "incident", "multistage", "elevated", "etw"],
        technical: "Sensors: ADMIN (firewall, kick, full program names), ETW (per-flow bytes + DNS lookups), DNS WATCH (lookup provenance; needs ~5 min of telemetry), INTEL (blocklist entries loaded; stale after 30 days), ROADS-OUT (hosts/proxy/DNS/router watcher: events, or 30 s polling), IDENTITY (programs known by publisher + folder). PARTIAL VIEW = ADMIN, ETW or INTEL off.",
        aliases: &["secure", "elevated risk", "threat active"], ..BLANK
    },
    GuideEntry {
        id: "quarantine", term: "MOVED ASIDE", name: "Unreadable file kept safe",
        category: Category::System, concern: Concern::Low,
        plain: "A settings or learning file couldn't be read, so ThoughtSlayer set it aside instead of overwriting it \u{2014} your data is kept for recovery.",
        means: "The original is renamed name.bad-<time> in the data folder; defaults are used until you fix or remove it.",
        aliases: &["could not be parsed", "quarantine", ".bad-"], ..BLANK
    },
    // ── Common programs ──
    // What each is, what's normal for it, and what would be unusual. "Signed by"
    // and paths are the normal case; the MONITOR table's expanded row shows the
    // real ones (double-click a connection).
    GuideEntry {
        id: "prog-svchost", term: "svchost.exe", name: "Service Host (Windows)",
        category: Category::Program,
        plain: "Runs Windows' background services \u{2014} networking, updates, audio and many more. Seeing many copies is normal.",
        means: "Each copy hosts one or more services. Most of its internet traffic goes to Microsoft (updates, time, licensing); your name lookups and network setup also run inside one.",
        todo: "Unusual only if it runs from anywhere but C:\\Windows\\System32, isn't signed by Microsoft, or connects to odd places at odd hours.",
        related: &["masquerade"], technical: "C:\\Windows\\System32\\svchost.exe \u{00B7} signed Microsoft Windows \u{00B7} started by services.exe.",
        ..BLANK
    },
    GuideEntry {
        id: "prog-lsass", term: "lsass.exe", name: "Local Security Authority (Windows)",
        category: Category::Program,
        plain: "Checks passwords and handles sign-in security. It should essentially never talk to the internet.",
        means: "Attackers target it to steal passwords, so any unusual activity around it matters.",
        todo: "An lsass.exe outside C:\\Windows\\System32, unsigned, or reaching the internet is a serious warning.",
        related: &["masquerade"], technical: "C:\\Windows\\System32\\lsass.exe \u{00B7} signed Microsoft Windows.", ..BLANK
    },
    GuideEntry {
        id: "prog-core", term: "csrss / smss / wininit / winlogon / services", name: "Windows core processes",
        category: Category::Program,
        plain: "Parts of Windows that start the system, sign you in and manage services. They don't browse the internet.",
        todo: "A copy of one of these names outside C:\\Windows\\System32, or unsigned, is a disguise.",
        related: &["masquerade"], technical: "All in C:\\Windows\\System32, all signed Microsoft Windows.",
        aliases: &["csrss.exe", "smss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsaiso.exe", "fontdrvhost.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-system", term: "System / System Idle", name: "Windows kernel",
        category: Category::Program,
        plain: "\"System\" (PID 4) is Windows itself \u{2014} file sharing and some drivers work through it. \"System Idle\" (PID 0) holds connections that just closed.",
        means: "File sharing (port 445) and network discovery (137, 138) show up under System. Recently closed connections (TIME_WAIT) belong to System Idle because their program has already let go.",
        related: &["state-time-wait", "process"],
        aliases: &["system", "system idle", "registry", "memory compression"], ..BLANK
    },
    GuideEntry {
        id: "prog-explorer", term: "explorer.exe", name: "Windows Explorer",
        category: Category::Program,
        plain: "Your desktop, taskbar and File Explorer.",
        means: "It may connect out briefly for search suggestions, cloud-folder thumbnails, or network drives.",
        todo: "Unusual if it runs from anywhere but C:\\Windows, or keeps a steady connection to an unfamiliar address.",
        technical: "C:\\Windows\\explorer.exe \u{00B7} signed Microsoft Windows.", ..BLANK
    },
    GuideEntry {
        id: "prog-winhelpers", term: "Windows helpers", name: "Small Windows background parts",
        category: Category::Program,
        plain: "Pieces of Windows that draw the screen, run small tasks and host settings: dwm, taskhostw, RuntimeBroker, sihost, ctfmon, conhost, dllhost and others.",
        means: "Most never touch the internet; background task hosts fetch things like weather and news tiles.",
        todo: "dllhost.exe (COM Surrogate) is sometimes imitated by malware \u{2014} check its location if it connects somewhere odd.",
        aliases: &["dwm.exe", "taskhostw.exe", "runtimebroker.exe", "sihost.exe", "ctfmon.exe", "conhost.exe",
                   "dllhost.exe", "backgroundtaskhost.exe", "audiodg.exe", "wmiprvse.exe", "spoolsv.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-update", term: "Windows Update", name: "Windows Update",
        category: Category::Program,
        plain: "Downloads and installs Windows updates (MoUsoCoreWorker, usoclient, TiWorker, TrustedInstaller).",
        means: "Big downloads from Microsoft and its delivery networks are normal, as is peer-to-peer sharing of updates on port 7680 (Delivery Optimization).",
        aliases: &["mousocoreworker.exe", "usoclient.exe", "wuauclt.exe", "tiworker.exe", "trustedinstaller.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-defender", term: "Microsoft Defender", name: "Windows' built-in antivirus",
        category: Category::Program,
        plain: "Windows Security's antivirus (MsMpEng, NisSrv, SmartScreen). It downloads updates and checks files and downloads with Microsoft.",
        aliases: &["msmpeng.exe", "nissrv.exe", "smartscreen.exe", "securityhealthservice.exe", "mpdefendercoreservice.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-search", term: "Windows Search", name: "Start-menu search",
        category: Category::Program,
        plain: "Searches your files and, from the Start menu, the web (Bing) \u{2014} SearchHost and SearchApp.",
        aliases: &["searchhost.exe", "searchapp.exe", "searchindexer.exe", "widgets.exe", "phoneexperiencehost.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-browser", term: "Web browsers", name: "chrome, msedge, firefox, brave, opera",
        category: Category::Program,
        plain: "Web browsers. Many connections to many places are normal \u{2014} every website pulls from dozens of servers.",
        means: "Browsers can use their own encrypted name lookups (secure DNS), so ThoughtSlayer learns that and doesn't treat it as suspicious. msedgewebview2.exe is Edge's engine inside other apps.",
        todo: "Look closer if a browser is started by something unexpected (a document, a script) or uploads a lot when you're not.",
        related: &["exfil", "spawn-chain"],
        aliases: &["chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "msedgewebview2.exe", "vivaldi.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-office", term: "Microsoft Office", name: "Word, Excel, PowerPoint, Outlook",
        category: Category::Program,
        plain: "Office apps connect to Microsoft for sign-in, cloud files and online features.",
        means: "Office opening documents is how many attacks start: a booby-trapped file makes Word or Excel launch PowerShell or a script.",
        todo: "An Office app starting PowerShell, cmd, mshta or a script host is serious \u{2014} see SPAWN-CHAIN.",
        related: &["spawn-chain"],
        aliases: &["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "olk.exe", "onenote.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-shell", term: "powershell.exe / cmd.exe", name: "Command tools",
        category: Category::Program, concern: Concern::Low,
        plain: "Powerful command tools. Admins and installers use them legitimately; attackers use them too.",
        means: "They're normal when you (or a known tool) run them. Connections from them that you didn't start deserve a look, especially if Office, a browser or a script launched them.",
        todo: "Check what started it: double-click the connection to see its parent chain.",
        related: &["spawn-chain", "lolbin"], aliases: &["powershell.exe", "pwsh.exe", "cmd.exe", "powershell_ise.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-lolbins", term: "rundll32 / mshta / certutil / regsvr32", name: "Built-in tools attackers misuse",
        category: Category::Program, concern: Concern::Low,
        plain: "Windows tools with legitimate jobs that attackers borrow to run or download malicious code.",
        means: "rundll32 runs code from libraries; mshta runs HTML apps; certutil manages certificates; regsvr32 registers components; bitsadmin schedules downloads; wscript/cscript run scripts; msiexec installs software. Their reaching non-Microsoft internet addresses is flagged as LOLBIN.",
        todo: "If one of these is talking to the internet and you didn't just install something, treat it as suspicious.",
        related: &["lolbin", "spawn-chain"],
        aliases: &["rundll32.exe", "mshta.exe", "certutil.exe", "regsvr32.exe", "bitsadmin.exe", "wscript.exe",
                   "cscript.exe", "msiexec.exe", "installutil.exe", "cmstp.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-cloud", term: "Cloud sync apps", name: "OneDrive, Dropbox, Google Drive",
        category: Category::Program,
        plain: "Keep folders in sync with the cloud. Large uploads are their normal job.",
        means: "ThoughtSlayer learns that these upload a lot, so big uploads from them don't raise EXFIL alerts.",
        related: &["exfil"],
        aliases: &["onedrive.exe", "dropbox.exe", "googledrivefs.exe", "googledrivesync.exe", "icloud.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-comms", term: "Chat & call apps", name: "Teams, Discord, Slack, Zoom",
        category: Category::Program,
        plain: "Chat, voice and video apps. Calls often connect straight to media servers by address, and chat keeps connections open all day.",
        means: "Connecting by address and steady check-ins are normal for them, so DIRECT-IP or BEACON notes about them are usually harmless.",
        related: &["direct-ip", "beacon"],
        aliases: &["teams.exe", "ms-teams.exe", "discord.exe", "slack.exe", "zoom.exe", "skype.exe", "whatsapp.exe", "telegram.exe", "signal.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-games", term: "Games & launchers", name: "Steam, Epic, Battle.net, games",
        category: Category::Program,
        plain: "Game launchers download games and updates; games connect to servers by address and on unusual ports.",
        means: "New ports and address-only connections are routine for games, so BASELINE or DIRECT-IP notes about them are usually harmless.",
        related: &["baseline", "direct-ip"],
        aliases: &["steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe", "battle.net.exe", "riotclientservices.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-dev", term: "Developer tools", name: "VS Code, Git, Node, Python, Java",
        category: Category::Program,
        plain: "Programming tools. They download packages, talk to code hosts, and run local servers \u{2014} often unsigned and changing often.",
        means: "Unsigned and frequently changing files are normal here, so ThoughtSlayer only treats unsigned changes as tampering inside Program Files or Windows.",
        todo: "Scripts you didn't write that start these and connect out deserve a look.",
        related: &["binary-swap", "signed"],
        aliases: &["code.exe", "git.exe", "git-remote-https.exe", "node.exe", "python.exe", "pythonw.exe", "java.exe", "javaw.exe", "cargo.exe", "rustc.exe"], ..BLANK
    },
    GuideEntry {
        id: "prog-claude", term: "claude.exe", name: "Claude desktop app",
        category: Category::Program,
        plain: "Anthropic's Claude app. It talks to Anthropic's servers while you use it.",
        aliases: &["claude"], ..BLANK
    },
    GuideEntry {
        id: "prog-thoughtslayer", term: "thoughtslayer.exe", name: "ThoughtSlayer itself",
        category: Category::Program,
        plain: "This program. It watches connections; it does not connect out to the internet on its own.",
        means: "Blocklist and GeoIP updates run as separate downloads only when you ask (UPDATE LISTS, ACTIONS \u{2192} TOOLS), and reverse name lookups go through Windows' own DNS service (turn them off in ACTIONS \u{2192} TOOLS). Decoy ports, when armed, only accept incoming knocks.",
        related: &["lists", "deception"], aliases: &["thoughtslayer", "visual_preview.exe"], ..BLANK
    },
];

// ── Lookups ────────────────────────────────────────────────────────

pub fn entries() -> &'static [GuideEntry] { ENTRIES }

pub fn get(id: &str) -> Option<&'static GuideEntry> {
    ENTRIES.iter().find(|e| e.id == id)
}

// ── Glossary: terms explained where they appear (U9) ─────────────

/// Jargon the guide explains, as it is written on screen: detection tags,
/// states, network and ThoughtSlayer terms (program names are left out —
/// they're everywhere). Longest first, so "DNS-EXFIL" wins over "DNS".
fn glossary_index() -> &'static [(&'static str, &'static str)] {
    static INDEX: std::sync::OnceLock<Vec<(&'static str, &'static str)>> = std::sync::OnceLock::new();
    INDEX.get_or_init(|| {
        let mut v: Vec<(&'static str, &'static str)> = Vec::new();
        for e in ENTRIES.iter().filter(|e| e.category != Category::Program) {
            for part in e.term.split(" / ") {
                let t = part.trim();
                // Only jargon: 3+ characters and no lower-case letters (plain
                // English words would be underlined everywhere).
                if t.chars().count() >= 3 && !t.chars().any(|c| c.is_lowercase()) && !v.iter().any(|(x, _)| *x == t) {
                    v.push((t, e.id));
                }
            }
        }
        v.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then(a.0.cmp(b.0)));
        v
    })
}

fn word_char(c: char) -> bool { c.is_alphanumeric() || c == '_' || c == '-' }

/// Guide terms in `text`: (byte start, byte end, entry id). Whole words,
/// case-sensitive, each term only at its first occurrence — calm, not a
/// page of underlines.
pub fn glossary_matches(text: &str) -> Vec<(usize, usize, &'static str)> {
    let mut out: Vec<(usize, usize, &'static str)> = Vec::new();
    let mut used: Vec<&'static str> = Vec::new();
    let index = glossary_index();
    let mut i = 0;
    let bytes = text.as_bytes();
    while i < bytes.len() {
        let at_boundary = i == 0 || text[..i].chars().next_back().map_or(true, |c| !word_char(c));
        if at_boundary && text.is_char_boundary(i) {
            if let Some(&(t, id)) = index.iter().find(|(t, id)| {
                !used.contains(id) && text[i..].starts_with(*t)
                    && text[i + t.len()..].chars().next().map_or(true, |c| !word_char(c))
            }) {
                out.push((i, i + t.len(), id));
                used.push(id);
                i += t.len();
                continue;
            }
        }
        i += text[i..].chars().next().map_or(1, |c| c.len_utf8());
    }
    out
}

/// Entry id explaining a detection kind. Exhaustive: a new `SignalKind` must
/// be explained before it compiles.
pub fn signal_entry_id(kind: SignalKind) -> &'static str {
    match kind {
        SignalKind::IntelHit          => "intel",
        SignalKind::AsnDrop           => "asn-drop",
        SignalKind::Masquerade        => "masquerade",
        SignalKind::SpawnChain        => "spawn-chain",
        SignalKind::HoneypotFlag      => "honeypot",
        SignalKind::Beaconing         => "beacon",
        SignalKind::BaselineDeviation => "baseline",
        SignalKind::BehaviorAnomaly   => "anomaly",
        SignalKind::ScanDetected      => "scan",
        SignalKind::LateralMovement   => "lateral",
        SignalKind::RuleViolation     => "rule",
        SignalKind::PolicyViolation   => "policy",
        SignalKind::Tripwire          => "tripwire",
        SignalKind::NewListenPort     => "listen",
        SignalKind::DnsExfil          => "dns-exfil",
        SignalKind::IocHashHit        => "ioc",
        SignalKind::MinerSignature    => "miner",
        SignalKind::NewLanDevice      => "lan-device",
        SignalKind::KernelBlock       => "kernel",
        SignalKind::DirectIpEgress    => "direct-ip",
        SignalKind::BinarySwap        => "binary-swap",
        SignalKind::DgaBurst          => "dga",
        SignalKind::CanaryName        => "canary",
        SignalKind::ExfilInversion    => "exfil",
        SignalKind::IdentityShift     => "impostor",
        SignalKind::FreshDownload     => "downloaded",
        SignalKind::NetPathChange     => "roads-out",
        SignalKind::WebServiceAbuse   => "web-service",
        SignalKind::BrowserDebug      => "browser-debug",
        SignalKind::SideloadEgress    => "sideload",
        SignalKind::RemoteControl     => "remote-control",
        SignalKind::BrowserSecrets    => "browser-secrets",
        SignalKind::ClipboardSwap     => "clipper",
        SignalKind::PasteTrap         => "paste-trap",
        SignalKind::Muzzled           => "muzzled",
        SignalKind::CaptureUpload     => "listening",
        SignalKind::PersistNet        => "persist-net",
        SignalKind::RemovableRun      => "usb-run",
        SignalKind::ArchiveStaging    => "staging",
        SignalKind::GhostThread       => "ghost-thread",
    }
}

/// The detection kind a Field Guide entry explains, if it is one.
pub fn kind_for_entry(id: &str) -> Option<SignalKind> {
    SignalKind::ALL.iter().copied().find(|k| signal_entry_id(*k) == id)
}

pub fn for_signal(kind: SignalKind) -> Option<&'static GuideEntry> {
    get(signal_entry_id(kind))
}

pub fn for_classification(c: Classification) -> &'static GuideEntry {
    let id = match c {
        Classification::Friend  => "friend",
        Classification::Foe     => "foe",
        Classification::Unknown => "unknown",
    };
    get(id).unwrap_or(&ENTRIES[0])
}

/// Entry for a TCP state as the sniffer names it ("TIME_WAIT", "UDP", …).
pub fn for_state(state: &str) -> Option<&'static GuideEntry> {
    let id = match state.trim().to_ascii_uppercase().as_str() {
        "ESTABLISHED" => "state-established",
        "SYN_SENT" => "state-syn-sent",
        "SYN_RECV" | "SYN_RECEIVED" => "state-syn-recv",
        "FIN_WAIT1" | "FIN_WAIT2" => "state-fin-wait",
        "CLOSE_WAIT" => "state-close-wait",
        "CLOSING" | "LAST_ACK" => "state-closing",
        "TIME_WAIT" => "state-time-wait",
        "CLOSED" | "DELETE_TCB" => "state-closed",
        "LISTEN" => "state-listen",
        "UDP" => "state-udp",
        _ => return None,
    };
    get(id)
}

/// The "Common programs" entry for a process name ("chrome.exe", "System"), if
/// the guide knows it. Case-insensitive; matches the term or an alias.
pub fn for_process(name: &str) -> Option<&'static GuideEntry> {
    let n = name.trim().to_ascii_lowercase();
    if n.is_empty() || n.starts_with('<') { return None; }
    ENTRIES.iter().filter(|e| e.category == Category::Program).find(|e| {
        e.term.eq_ignore_ascii_case(&n) || e.aliases.iter().any(|a| a.eq_ignore_ascii_case(&n))
    })
}

/// An incident told in plain words.
#[derive(Debug, Clone)]
pub struct IncidentStory {
    /// One sentence: who, how many, how serious.
    pub headline: String,
    /// Each distinct kind of detection in the order it first happened, with
    /// how many times it occurred.
    pub steps:    Vec<(&'static GuideEntry, u32)>,
    pub overall:  Concern,
    /// Extra context (several programs involved, several techniques).
    pub notes:    Vec<String>,
    /// What to do first: the most serious step's advice.
    pub first:    &'static str,
}

/// Concern for an incident severity label (LOW / MEDIUM / HIGH / CRITICAL).
pub fn concern_for_severity(label: &str) -> Concern {
    match label {
        "CRITICAL" => Concern::Critical,
        "HIGH" => Concern::High,
        "MEDIUM" => Concern::Medium,
        _ => Concern::Low,
    }
}

/// Where an incident's program came from (P8): the Mark of the Web of the
/// earliest downloaded program in its family. Hosts only — never a URL
/// (URLs can carry tokens; the parser keeps none).
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadLine {
    /// File name ("setup.exe").
    pub file:     String,
    /// Host it came from ("" = unknown).
    pub host:     String,
    /// Host of the page that linked it ("" = none / same).
    pub referrer: String,
    pub age_secs: Option<f64>,
}

/// "You downloaded setup.exe from files.example (linked from forum.example) 12 min ago."
pub fn download_sentence(d: &DownloadLine) -> String {
    let from = if d.host.is_empty() { "the internet".to_string() } else { d.host.clone() };
    let via = if d.referrer.is_empty() || d.referrer.eq_ignore_ascii_case(&d.host) { String::new() }
              else { format!(" (linked from {})", d.referrer) };
    let when = d.age_secs.map(|a| format!(" {}", crate::core::evidence::age_text(a))).unwrap_or_default();
    format!("You downloaded {} from {}{}{}.", d.file, from, via, when)
}

pub fn describe_incident(inc: &crate::core::correlation::Incident) -> IncidentStory {
    describe_incident_from(inc, None)
}

/// The incident story, led by where it started when that is known (P8):
/// "You downloaded X from Y … Since then, X → Z set off N detections …".
pub fn describe_incident_from(inc: &crate::core::correlation::Incident, origin: Option<&DownloadLine>) -> IncidentStory {
    let mut steps: Vec<(&'static GuideEntry, u32)> = Vec::new();
    for s in &inc.chain {
        let Some(e) = for_signal(s.kind) else { continue };
        match steps.iter_mut().find(|(x, _)| x.id == e.id) {
            Some((_, n)) => *n += s.count.max(1),
            None => steps.push((e, s.count.max(1))),
        }
    }
    let overall = concern_for_severity(inc.severity_label());
    let names = inc.process_names();
    let who = if names.is_empty() { inc.process.clone() } else { names.join(" \u{2192} ") };
    let total: u32 = steps.iter().map(|(_, n)| *n).sum();
    let kinds = steps.len();
    let body = format!("{} detection{} of {} kind{} within a few minutes. Overall: {} \u{2014} {}",
        total, if total == 1 { "" } else { "s" }, kinds, if kinds == 1 { "" } else { "s" },
        inc.severity_label(), overall.answer());
    let headline = match origin {
        Some(d) => format!("{} Since then, {} set off {}", download_sentence(d), who, body),
        None => format!("{} was involved in {}", who, body),
    };
    let mut notes = Vec::new();
    if inc.is_multistage() {
        notes.push("Several different kinds of attack behaviour from the same place are much more likely to be real than any one alone.".to_string());
    }
    if inc.is_cross_process() {
        notes.push(format!("It spans a family of programs ({}) \u{2014} one started another.", names.join(" \u{2192} ")));
    }
    let first = steps.iter().max_by_key(|(e, _)| e.concern).map(|(e, _)| e.todo).unwrap_or("");
    IncidentStory { headline, steps, overall, notes, first }
}

/// Best entry for an alert / incident-step message, from the wording the
/// detectors actually use. Ordered from most to least specific; None when the
/// message names nothing the guide explains (the caller falls back to the
/// alert level).
pub fn for_message(message: &str) -> Option<&'static GuideEntry> {
    let m = message.to_ascii_lowercase();
    // Strip decoration: emoji / symbols, then an ATT&CK prefix "[T1071] ".
    let body = m.trim_start_matches(|c: char| !c.is_ascii_alphanumeric() && c != '[');
    let body = if body.starts_with("[t") {
        body.split_once("] ").map(|(_, rest)| rest).unwrap_or(body)
    } else { body };
    let starts = |p: &str| body.starts_with(p);
    let has = |p: &str| m.contains(p);

    // 1. A detector's own tag at the start of the text.
    const LEADING: &[(&str, &str)] = &[
        ("canary", "canary"), ("direct-ip", "direct-ip"), ("binary-swap", "binary-swap"),
        ("binary swapped", "binary-swap"), ("dga:", "dga"), ("exfil:", "exfil"),
        ("upload anomaly", "exfil"), ("dns-exfil", "dns-exfil"), ("tripwire", "tripwire"),
        ("honeypot", "honeypot"), ("suspect (honeypot)", "honeypot"), ("suspect:", "honeypot"),
        ("sweep:", "scan"), ("scan:", "scan"), ("anomaly:", "anomaly"), ("rule", "rule"),
        ("baseline:", "baseline"), ("ioc:", "ioc"), ("intel:", "intel"), ("asn-drop", "asn-drop"),
        ("policy:", "policy"), ("kernel-", "kernel"), ("new lan device", "lan-device"),
        ("zero-trust block", "policy"), ("zt-blocked", "policy"), ("auto-block", "policy"),
        ("auto-blocked", "policy"), ("impostor", "impostor"), ("downloaded:", "downloaded"),
        ("roads-out", "roads-out"), ("web-service", "web-service"), ("browser-debug", "browser-debug"),
        ("remote-control", "remote-control"), ("browser-secrets", "browser-secrets"), ("clipper", "clipper"),
        ("listening", "listening"), ("persist+net", "persist-net"),
        ("usb-run", "usb-run"), ("staging:", "staging"), ("away:", "away"), ("ghost-thread", "ghost-thread"),
        ("muzzled", "muzzled"),
    ];
    for (p, id) in LEADING {
        if starts(p) { return get(id); }
    }
    // 2. A classification reason inside the text ("proc → ip:port (reason)").
    if starts("integrity:") || has("masquerade") {
        return get(if has("spawn chain") { "spawn-chain" } else { "masquerade" });
    }
    const INSIDE: &[(&str, &str)] = &[
        ("suspicious spawn chain", "spawn-chain"), ("lolbin:", "lolbin"), ("doh-bypass", "doh-bypass"),
        ("tor-exit", "intel"), ("blocklist:", "intel"), ("asn-drop", "asn-drop"),
        ("(honeypot:", "honeypot"), ("honeypot:", "honeypot"), ("stratum(", "miner"),
        ("(ioc:", "ioc"), ("ioc:", "ioc"), ("(policy:", "policy"), ("zero-trust default-deny", "policy"),
        ("not in allowed ports", "policy"), ("user foe", "friends-list"),
        ("distinct lan hosts", "lateral"), ("canary", "canary"),
        ("could not be parsed", "quarantine"), ("not elevated", "elevated"),
        ("running elevated", "elevated"), ("etw kernel telemetry", "etw"),
        ("wfp kernel", "kernel"), ("deception", "deception"), ("soar", "soar"),
        ("dry-run", "soar"), ("zero-trust", "zero-trust"), ("blocklist update", "lists"),
        ("intel, policies", "lists"), ("firewall", "block"), ("unblock", "block"),
        ("kick", "kick"), ("marked ", "friends-list"), ("block ", "block"),
    ];
    for (p, id) in INSIDE {
        if has(p) { return get(id); }
    }
    None
}

/// Entries matching `query` (case-insensitive), best first. Empty query → none.
pub fn search(query: &str) -> Vec<&'static GuideEntry> {
    let q = query.trim().to_lowercase();
    if q.is_empty() { return Vec::new(); }
    let mut scored: Vec<(u32, usize, &'static GuideEntry)> = ENTRIES.iter().enumerate().filter_map(|(i, e)| {
        let term = e.term.to_lowercase();
        let score = if term == q || e.aliases.iter().any(|a| a.to_lowercase() == q) { 100 }
            else if term.starts_with(&q) { 80 }
            else if term.contains(&q) || e.aliases.iter().any(|a| a.to_lowercase().contains(&q)) { 60 }
            else if e.name.to_lowercase().contains(&q) { 40 }
            else if [e.plain, e.means, e.innocent, e.todo, e.technical].iter().any(|t| t.to_lowercase().contains(&q)) { 20 }
            else { 0 };
        (score > 0).then_some((score, i, e))
    }).collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    scored.into_iter().map(|(_, _, e)| e).collect()
}

// ── Printable export ───────────────────────────────────────────────

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// A self-contained, printable HTML field guide (no scripts, no external
/// resources — safe to open anywhere, fine to print or hand to an inspector).
pub fn export_html(generated: &str) -> String {
    let mut h = String::with_capacity(64 * 1024);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
    h.push_str("<title>ThoughtSlayer Field Guide</title>\n<style>\n");
    h.push_str(":root{--bg:#050505;--card:#0d0c08;--ink:#d8d4c4;--dim:#8d8870;--gold:#e8c860;--rule:#2a2618;\
--info:#8fd6a0;--low:#d8cc8c;--medium:#e0b040;--high:#ff9a6a;--critical:#ff6060}\n\
body{background:var(--bg);color:var(--ink);font:14px/1.5 Consolas,'Cascadia Mono',monospace;margin:0 auto;max-width:980px;padding:24px 16px}\n\
h1{color:var(--gold);letter-spacing:.08em;margin:0}h2{color:var(--gold);border-bottom:1px solid var(--rule);padding-bottom:4px;margin-top:40px}\n\
.sub{color:var(--dim)}.toc a{color:var(--ink)}.card{background:var(--card);border:1px solid var(--rule);border-radius:6px;padding:12px 16px;margin:12px 0;break-inside:avoid}\n\
.term{color:var(--gold);font-size:16px;font-weight:bold}.name{color:var(--dim)}.plain{font-size:15px;margin:6px 0}\n\
.lvl{display:inline-block;border:1px solid currentColor;border-radius:3px;padding:0 6px;font-size:11px;margin-left:8px}\n\
.Info{color:var(--info)}.Low{color:var(--low)}.Medium{color:var(--medium)}.High{color:var(--high)}.Critical{color:var(--critical)}\n\
dt{color:var(--dim);margin-top:6px}dd{margin:0 0 0 0}.tech{color:var(--dim);font-size:12px}\n\
@media print{:root{--bg:#fff;--card:#fff;--ink:#111;--dim:#555;--gold:#6a5200;--rule:#bbb;--info:#1a7a3a;--low:#6d6400;--medium:#8a5a00;--high:#b24a10;--critical:#b00000}\
body{max-width:none}h2{break-after:avoid}}\n</style></head><body>\n");
    h.push_str("<h1>THOUGHTSLAYER FIELD GUIDE</h1>\n");
    h.push_str(&format!("<p class=\"sub\">What everything on screen means, in plain words. Generated {} \u{2014} everything here is also in the app's GUIDE tab (F1).</p>\n", esc(generated)));
    h.push_str("<p class=\"toc\">");
    for c in Category::ALL {
        h.push_str(&format!("<a href=\"#{}\">{}</a> &middot; ", category_anchor(c), esc(c.label())));
    }
    h.push_str("</p>\n");
    for c in Category::ALL {
        h.push_str(&format!("<h2 id=\"{}\">{}</h2>\n<p class=\"sub\">{}</p>\n", category_anchor(c), esc(c.label()), esc(c.blurb())));
        for e in ENTRIES.iter().filter(|e| e.category == c) {
            let lvl = format!("{:?}", e.concern);
            h.push_str(&format!("<div class=\"card\" id=\"{}\"><span class=\"term\">{}</span> <span class=\"name\">\u{2014} {}</span><span class=\"lvl {}\">{}</span>\n",
                esc(e.id), esc(e.term), esc(e.name), lvl, e.concern.short()));
            h.push_str(&format!("<p class=\"plain\">{}</p><dl>\n", esc(e.plain)));
            if !e.means.is_empty() { h.push_str(&format!("<dt>What it means</dt><dd>{}</dd>\n", esc(e.means))); }
            h.push_str(&format!("<dt>Should I worry?</dt><dd class=\"{}\">{}</dd>\n", lvl, esc(e.concern.answer())));
            if !e.innocent.is_empty() { h.push_str(&format!("<dt>Often harmless when</dt><dd>{}</dd>\n", esc(e.innocent))); }
            if !e.todo.is_empty() { h.push_str(&format!("<dt>What to do</dt><dd>{}</dd>\n", esc(e.todo))); }
            if !e.actions.is_empty() {
                let acts: Vec<String> = e.actions.iter().map(|a| format!("<b>{}</b> \u{2014} {}", esc(a.label()), esc(a.how_today()))).collect();
                h.push_str(&format!("<dt>How</dt><dd>{}</dd>\n", acts.join("<br>")));
            }
            if !e.places.is_empty() {
                let p: Vec<&str> = e.places.iter().map(|p| p.label()).collect();
                h.push_str(&format!("<dt>Where you'll see it</dt><dd>{}</dd>\n", esc(&p.join(", "))));
            }
            if !e.technical.is_empty() { h.push_str(&format!("<dt>Technical</dt><dd class=\"tech\">{}</dd>\n", esc(e.technical))); }
            h.push_str("</dl></div>\n");
        }
    }
    h.push_str("</body></html>\n");
    h
}

fn category_anchor(c: Category) -> &'static str {
    match c {
        Category::Verdict => "verdicts", Category::Detection => "detections", Category::Program => "programs", Category::Defense => "defenses",
        Category::Network => "network", Category::State => "states", Category::System => "terms",
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    const ALL_KINDS: [SignalKind; 40] = [
        SignalKind::IntelHit, SignalKind::AsnDrop, SignalKind::Masquerade, SignalKind::SpawnChain,
        SignalKind::HoneypotFlag, SignalKind::Beaconing, SignalKind::BaselineDeviation,
        SignalKind::BehaviorAnomaly, SignalKind::ScanDetected, SignalKind::LateralMovement,
        SignalKind::RuleViolation, SignalKind::PolicyViolation, SignalKind::Tripwire,
        SignalKind::NewListenPort, SignalKind::DnsExfil, SignalKind::IocHashHit,
        SignalKind::MinerSignature, SignalKind::NewLanDevice, SignalKind::KernelBlock,
        SignalKind::DirectIpEgress, SignalKind::BinarySwap, SignalKind::DgaBurst,
        SignalKind::CanaryName, SignalKind::ExfilInversion,
        SignalKind::IdentityShift, SignalKind::FreshDownload, SignalKind::NetPathChange,
        SignalKind::WebServiceAbuse, SignalKind::BrowserDebug, SignalKind::SideloadEgress,
        SignalKind::RemoteControl, SignalKind::BrowserSecrets, SignalKind::ClipboardSwap,
        SignalKind::CaptureUpload, SignalKind::PersistNet, SignalKind::RemovableRun,
        SignalKind::ArchiveStaging, SignalKind::GhostThread, SignalKind::PasteTrap, SignalKind::Muzzled,
    ];

    #[test]
    fn ids_are_unique_and_every_entry_is_complete() {
        let mut ids = HashSet::new();
        for e in ENTRIES {
            assert!(ids.insert(e.id), "duplicate id {}", e.id);
            assert!(!e.id.is_empty() && !e.term.is_empty() && !e.name.is_empty(), "{} incomplete", e.id);
            assert!(e.plain.ends_with('.') || e.plain.ends_with(')'), "{}: plain should be a sentence", e.id);
            // Anything that asks for attention must say what to do about it.
            if e.concern >= Concern::Medium { assert!(!e.todo.is_empty(), "{} has no 'what to do'", e.id); }
        }
    }

    #[test]
    fn the_all_list_is_complete_and_entries_map_back() {
        assert_eq!(SignalKind::ALL.len(), ALL_KINDS.len());
        for k in ALL_KINDS { assert!(SignalKind::ALL.contains(&k), "{k:?} missing from SignalKind::ALL"); }
        assert_eq!(kind_for_entry("anomaly"), Some(SignalKind::BehaviorAnomaly));
        assert_eq!(kind_for_entry("friend"), None);
    }

    #[test]
    fn every_signal_kind_is_explained() {
        for k in ALL_KINDS {
            let e = for_signal(k).unwrap_or_else(|| panic!("{:?} → {} has no entry", k, signal_entry_id(k)));
            assert_eq!(e.category, Category::Detection, "{:?}", k);
        }
    }

    #[test]
    fn related_links_resolve() {
        for e in ENTRIES {
            for r in e.related { assert!(get(r).is_some(), "{} links to missing {}", e.id, r); }
            assert!(!e.related.contains(&e.id), "{} links to itself", e.id);
        }
    }

    #[test]
    fn states_and_verdicts_resolve() {
        for s in ["ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2", "CLOSE_WAIT",
                  "CLOSING", "LAST_ACK", "TIME_WAIT", "CLOSED", "DELETE_TCB", "LISTEN", "UDP", "time_wait"] {
            assert!(for_state(s).is_some(), "{s}");
        }
        assert!(for_state("BOGUS").is_none());
        assert_eq!(for_classification(Classification::Foe).id, "foe");
        assert_eq!(for_classification(Classification::Unknown).id, "unknown");
    }

    #[test]
    fn real_alert_wording_maps_to_the_right_entry() {
        let cases = [
            ("[T1552] CANARY: pwsh.exe (pid 24244) looked up vpn-x.corp-y.internal \u{2014} a decoy", "canary"),
            ("[T1071] DIRECT-IP: drop.exe \u{2192} 45.9.8.7:443 \u{2014} unsigned", "direct-ip"),
            ("[T1554] BINARY-SWAP: app.exe was replaced at C:\\x", "binary-swap"),
            ("[T1568.002] DGA: evil.exe failed to resolve 9 different random-looking domains", "dga"),
            ("[T1041] EXFIL: chrome.exe uploaded 50 MB", "exfil"),
            ("\u{26A0} UPLOAD ANOMALY: chrome.exe \u{2192} 1.2.3.4", "exfil"),
            ("[T1048] DNS-EXFIL: tunnel.example \u{2014} 40 queries", "dns-exfil"),
            ("[T1046] TRIPWIRE: 1.2.3.4:5555 probed decoy port 3389", "tripwire"),
            ("\u{2620} HONEYPOT: 1.2.3.4 \u{2014} hp-ports(23,2222)", "honeypot"),
            ("\u{26A1} SUSPECT (honeypot): 1.2.3.4 \u{2014} 5 ports", "honeypot"),
            ("\u{26A1} SWEEP: 12 distinct ports contacted on 1.2.3.4 in 10s", "scan"),
            ("\u{26A1} SCAN: 1.2.3.4 probed 9 of our ports in 10s", "scan"),
            ("[T1071] ANOMALY: svchost.exe \u{2014} new-ASN, off-hours (score 65)", "anomaly"),
            ("[T1071] RULE: RULE [multi_country] Process contacting many countries", "rule"),
            ("[T1571] BASELINE: chrome.exe \u{2192} new remote port 4444", "baseline"),
            ("\u{26A1} worm.exe contacted 12 distinct LAN hosts in 60s \u{2014} possible lateral movement", "lateral"),
            ("svchost.exe \u{2192} 5.6.7.8:443 (masquerade: unsigned svchost.exe)", "masquerade"),
            ("powershell.exe \u{2192} 5.6.7.8:443 (suspicious spawn chain: winword.exe \u{2192} powershell.exe)", "spawn-chain"),
            ("certutil.exe \u{2192} 5.6.7.8:443 (lolbin: certutil.exe outbound to non-Microsoft IP)", "lolbin"),
            ("app.exe \u{2192} 1.1.1.1:443 (doh-bypass: app.exe direct DNS-over-HTTPS resolver contact)", "doh-bypass"),
            ("app.exe \u{2192} 5.6.7.8:443 (blocklist: firehol_level1)", "intel"),
            ("app.exe \u{2192} 5.6.7.8:443 (tor-exit: non-browser process app.exe)", "intel"),
            ("app.exe \u{2192} 5.6.7.8:443 (asn-drop: AS1234 on Spamhaus DROP)", "asn-drop"),
            ("app.exe \u{2192} 5.6.7.8:443 (ioc: binary sha256 abcd\u{2026})", "ioc"),
            ("app.exe \u{2192} 5.6.7.8:443 (policy: egress 5.6.7.8:443 denied \u{2014} no allowlist (Zero-Trust default-deny))", "policy"),
            ("app.exe \u{2192} 5.6.7.8:443 (user foe list)", "friends-list"),
            ("app.exe \u{2192} 5.6.7.8:3333 (honeypot: stratum(3333))", "honeypot"),
            ("[T1046] new LAN device 192.168.1.50 (aa:bb) \u{2014} randomized MAC \u{2014} unrecognized", "lan-device"),
            ("KERNEL-BLOCK: evil.exe -> 1.2.3.4:443 (known bad)", "kernel"),
            ("NOT ELEVATED \u{2014} firewall block, kick, and full process resolution are disabled.", "elevated"),
            ("ETW kernel telemetry active \u{2014} per-flow byte counts + forward DNS enabled", "etw"),
            ("port_baselines.json could not be parsed \u{2014} moved aside", "quarantine"),
            ("DECEPTION ARMED \u{2014} 5/6 honeyport(s) listening", "deception"),
            ("Canary names created \u{2014} any lookup of these alerts: a, b, c", "canary"),
            ("Block 1.2.3.4: rule added", "block"),
            ("Marked 1.2.3.4 as FRIEND", "friends-list"),
            ("\u{1F6AB} ZERO-TRUST BLOCK: 1.2.3.4 (app.exe) \u{2014} Kick: ok", "policy"),
            ("[T1036.005] IMPOSTOR: chrome.exe at C:\\Users\\a\\Temp\\chrome.exe is unsigned", "impostor"),
            ("[T1204.002] DOWNLOADED: tool.exe was downloaded from files.example 3 min ago", "downloaded"),
            ("[T1557] ROADS-OUT: web traffic now goes through a proxy at 198.51.100.7:3128", "roads-out"),
            ("[T1567] WEB-SERVICE: update.exe (an unsigned program) looked up api.telegram.org", "web-service"),
            ("[T1539] BROWSER-DEBUG: stealer.exe (pid 9) is connected to chrome.exe's remote-debugging port 9222", "browser-debug"),
        ];
        for (msg, want) in cases {
            let got = for_message(msg).map(|e| e.id);
            assert_eq!(got, Some(want), "{msg}");
        }
        assert!(for_message("ThoughtSlayer initialized").is_none(), "plain status → caller's fallback");
        assert!(for_message("chrome.exe \u{2192} 1.2.3.4:443").is_none());
    }

    #[test]
    fn programs_are_found_by_name_or_alias() {
        assert_eq!(for_process("svchost.exe").map(|e| e.id), Some("prog-svchost"));
        assert_eq!(for_process("CHROME.EXE").map(|e| e.id), Some("prog-browser"));
        assert_eq!(for_process("rundll32.exe").map(|e| e.id), Some("prog-lolbins"));
        assert_eq!(for_process("System").map(|e| e.id), Some("prog-system"));
        assert!(for_process("<exited>").is_none());
        assert!(for_process("totally-unknown.exe").is_none());
        // No two program entries claim the same name.
        let mut names = HashSet::new();
        for e in ENTRIES.iter().filter(|e| e.category == Category::Program) {
            for n in std::iter::once(e.term).chain(e.aliases.iter().copied()) {
                assert!(names.insert(n.to_ascii_lowercase()), "{n} listed twice");
            }
        }
    }

    #[test]
    fn incidents_read_as_a_plain_story() {
        use crate::core::correlation::{ChainStep, Incident};
        let step = |kind: SignalKind, sev: u8, count: u32| ChainStep {
            ts: 1000.0, kind, technique: kind.attack_technique(), severity: sev,
            remote: None, detail: String::new(), count,
        };
        let inc = Incident {
            id: 1, process: "powershell.exe".into(), pids: vec![20], remotes: vec![],
            chain: vec![step(SignalKind::SpawnChain, 85, 1), step(SignalKind::DirectIpEgress, 55, 2),
                        step(SignalKind::SpawnChain, 85, 1)],
            first_seen: 1000.0, last_seen: 1010.0,
            members: vec![(10, "winword.exe".into()), (20, "powershell.exe".into())], ancestors: vec![],
        };
        let s = describe_incident(&inc);
        assert_eq!(s.steps.len(), 2, "one line per kind of detection");
        assert_eq!((s.steps[0].0.id, s.steps[0].1), ("spawn-chain", 2));
        assert_eq!((s.steps[1].0.id, s.steps[1].1), ("direct-ip", 2));
        assert!(s.headline.contains("4 detections of 2 kinds"), "{}", s.headline);
        assert!(s.notes.iter().any(|n| n.contains("Several different kinds")));
        assert!(s.notes.iter().any(|n| n.contains("winword.exe")));
        assert_eq!(s.first, get("spawn-chain").unwrap().todo, "advice from the most serious step");
    }

    #[test]
    fn incidents_lead_with_where_they_started() {
        use crate::core::correlation::{ChainStep, Incident};
        let inc = Incident {
            id: 2, process: "payload.exe".into(), pids: vec![30], remotes: vec![],
            chain: vec![ChainStep { ts: 1.0, kind: SignalKind::ExfilInversion, technique: "T1041", severity: 70,
                                    remote: None, detail: String::new(), count: 1 }],
            first_seen: 1.0, last_seen: 2.0,
            members: vec![(30, "payload.exe".into())], ancestors: vec![(20, "setup.exe".into())],
        };
        let d = DownloadLine { file: "setup.exe".into(), host: "files.example".into(), referrer: "forum.example".into(), age_secs: Some(720.0) };
        let s = describe_incident_from(&inc, Some(&d));
        assert!(s.headline.starts_with("You downloaded setup.exe from files.example (linked from forum.example) 12 min ago. Since then, payload.exe set off 1 detection of 1 kind"),
                "{}", s.headline);
        // Same host as referrer: not repeated; unknown host and age: plain words.
        let d2 = DownloadLine { file: "a.exe".into(), host: String::new(), referrer: String::new(), age_secs: None };
        assert_eq!(download_sentence(&d2), "You downloaded a.exe from the internet.");
        let d3 = DownloadLine { file: "a.exe".into(), host: "x.example".into(), referrer: "X.example".into(), age_secs: None };
        assert_eq!(download_sentence(&d3), "You downloaded a.exe from x.example.");
        // No mark: unchanged.
        assert_eq!(describe_incident_from(&inc, None).headline, describe_incident(&inc).headline);
        assert!(describe_incident(&inc).headline.starts_with("payload.exe was involved in 1 detection"));
        // Never a URL: the line is built from hosts only.
        assert!(!download_sentence(&d).contains('/') && !download_sentence(&d).contains('?'));
    }

    #[test]
    fn glossary_finds_jargon_once_as_whole_words() {
        let t = "[T1071] DIRECT-IP: x.exe reached 1.2.3.4 (FOE) \u{2014} DIRECT-IP again, TIME_WAIT, and DNS-EXFIL";
        let m: Vec<(&str, &str)> = glossary_matches(t).into_iter().map(|(a, b, id)| (&t[a..b], id)).collect();
        assert!(m.contains(&("DIRECT-IP", "direct-ip")));
        assert_eq!(m.iter().filter(|(_, id)| *id == "direct-ip").count(), 1, "first occurrence only");
        assert!(m.contains(&("FOE", "foe")));
        assert!(m.contains(&("TIME_WAIT", "state-time-wait")));
        assert!(m.contains(&("DNS-EXFIL", "dns-exfil")), "the longer term wins: {m:?}");
        // Not inside other words, not lower-case prose, not program names.
        assert!(glossary_matches("FOES and foe and SUPERFOE").is_empty());
        assert!(glossary_matches("svchost.exe chrome.exe").is_empty());
        assert!(glossary_matches("").is_empty());
        // Multi-byte text is walked safely.
        let u = "caf\u{e9} \u{2192} ROUTINE \u{2014} \u{00B7}";
        assert_eq!(glossary_matches(u).iter().map(|(a, b, _)| &u[*a..*b]).collect::<Vec<_>>(), vec!["ROUTINE"]);
    }

    #[test]
    fn search_ranks_exact_terms_first() {
        assert_eq!(search("dga")[0].id, "dga");
        assert_eq!(search("TIME_WAIT")[0].id, "state-time-wait");
        assert_eq!(search("unknwn")[0].id, "unknown");
        assert!(search("exited").iter().any(|e| e.id == "process"));
        assert!(search("   ").is_empty());
        assert!(search("zzzzqq").is_empty());
    }

    #[test]
    fn export_is_self_contained_and_escaped() {
        let h = export_html("2026-09-25 20:00");
        assert!(h.starts_with("<!DOCTYPE html>") && h.ends_with("</html>\n"));
        assert!(!h.contains("<script") && !h.contains("http://") && !h.contains("https://"), "no scripts or remote resources");
        for e in ENTRIES { assert!(h.contains(&format!("id=\"{}\"", e.id)), "{} missing", e.id); }
        assert!(h.contains("&lt;exited&gt;"), "text is HTML-escaped");
        assert!(h.contains("@media print"));
    }
}
