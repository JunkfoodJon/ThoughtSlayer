//! Web-service abuse (INTELLIGENCE_BATCH2_PLAN D5, ATT&CK T1567 "Exfiltration
//! Over Web Service" / T1102 "Web Service" / T1572 "Protocol Tunneling").
//!
//! Commodity infostealers and RATs rarely run their own servers any more: they
//! post stolen data to a **Telegram bot** or a **Discord webhook**, stage their
//! next stage on a **paste site** or a **raw code host**, drop files on a
//! **file-sharing** service, and reach home through a free **tunnel** or a
//! **dynamic-DNS** name. All of those are ordinary services — for their own
//! apps and your browser. DNS-Client telemetry already tells us *which process*
//! looked up *which name*, so "a program that isn't the service's app looked
//! it up" is a precise, nearly free signal:
//!
//! - browsers and each service's own app (telegram.exe, discord.exe,
//!   dropbox.exe, …) are owners and never judged;
//! - **unsigned** non-owners alert (severity by service kind, raised further
//!   when the program is a fresh download);
//! - **signed** non-owners only go on the signal bus (quietly: many signed
//!   tools legitimately fetch from GitHub or talk to Discord's API);
//! - each (program, service) pair reports once per session (Calm).
//!
//! Pure matching + a small session memory; the app feeds it DNS events.

use std::collections::HashSet;

/// One kind of abusable service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Service {
    /// Registrable suffix matched on a whole-label boundary.
    pub suffix: &'static str,
    /// Plain name ("a Telegram bot API").
    pub label:  &'static str,
    /// Base severity when an unsigned non-owner uses it.
    pub base:   u8,
    /// Its own apps (lower-case exe names), besides browsers.
    pub owners: &'static [&'static str],
}

const TELEGRAM: &[&str] = &["telegram.exe", "ayugram.exe", "kotatogram.exe", "unigram.exe"];
const DISCORD: &[&str] = &["discord.exe", "discordptb.exe", "discordcanary.exe", "vesktop.exe", "webcord.exe"];
const DEV: &[&str] = &["git.exe", "git-remote-https.exe", "gh.exe", "code.exe", "devenv.exe", "winget.exe",
                       "appinstaller.exe", "scoop.exe", "choco.exe", "npm.exe", "pip.exe", "cargo.exe", "rustup.exe"];

pub const SERVICES: &[Service] = &[
    Service { suffix: "api.telegram.org", label: "a Telegram bot API", base: 70, owners: TELEGRAM },
    Service { suffix: "discord.com", label: "Discord (webhooks)", base: 60, owners: DISCORD },
    Service { suffix: "discordapp.com", label: "Discord (webhooks)", base: 60, owners: DISCORD },
    Service { suffix: "cdn.discordapp.com", label: "a Discord attachment store", base: 60, owners: DISCORD },
    Service { suffix: "pastebin.com", label: "a paste site", base: 55, owners: &[] },
    Service { suffix: "paste.ee", label: "a paste site", base: 55, owners: &[] },
    Service { suffix: "hastebin.com", label: "a paste site", base: 55, owners: &[] },
    Service { suffix: "rentry.co", label: "a paste site", base: 55, owners: &[] },
    Service { suffix: "raw.githubusercontent.com", label: "a raw code host", base: 45, owners: DEV },
    Service { suffix: "gist.githubusercontent.com", label: "a raw code host", base: 45, owners: DEV },
    Service { suffix: "transfer.sh", label: "a file drop", base: 60, owners: &[] },
    Service { suffix: "file.io", label: "a file drop", base: 60, owners: &[] },
    Service { suffix: "gofile.io", label: "a file drop", base: 60, owners: &[] },
    Service { suffix: "anonfiles.com", label: "a file drop", base: 60, owners: &[] },
    Service { suffix: "mega.nz", label: "a file-sharing service", base: 55, owners: &["megasync.exe"] },
    Service { suffix: "mediafire.com", label: "a file-sharing service", base: 50, owners: &[] },
    Service { suffix: "ngrok.io", label: "a tunnel", base: 65, owners: &["ngrok.exe"] },
    Service { suffix: "ngrok-free.app", label: "a tunnel", base: 65, owners: &["ngrok.exe"] },
    Service { suffix: "trycloudflare.com", label: "a tunnel", base: 65, owners: &["cloudflared.exe"] },
    Service { suffix: "loca.lt", label: "a tunnel", base: 65, owners: &[] },
    Service { suffix: "serveo.net", label: "a tunnel", base: 65, owners: &[] },
    Service { suffix: "duckdns.org", label: "a dynamic-DNS name", base: 50, owners: &[] },
    Service { suffix: "no-ip.com", label: "a dynamic-DNS name", base: 50, owners: &["ducservice.exe"] },
    Service { suffix: "ddns.net", label: "a dynamic-DNS name", base: 50, owners: &[] },
    Service { suffix: "hopto.org", label: "a dynamic-DNS name", base: 50, owners: &[] },
    Service { suffix: "workers.dev", label: "a free hosting subdomain", base: 45, owners: &[] },
    Service { suffix: "pages.dev", label: "a free hosting subdomain", base: 45, owners: &[] },
    // Public blockchain nodes (BATCH5 I-2): some malware reads its server
    // address from a smart contract ("EtherHiding"), which can't be taken down.
    Service { suffix: "infura.io", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "g.alchemy.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "publicnode.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "llamarpc.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "drpc.org", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "1rpc.io", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "rpc.ankr.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "cloudflare-eth.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "polygon-rpc.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "bsc-dataseed.binance.org", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "bsc-dataseed.bnbchain.org", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "data-seed-prebsc-1-s1.binance.org", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "bsc-testnet-rpc.publicnode.com", label: CHAIN, base: 55, owners: WALLETS },
    Service { suffix: "api.mainnet-beta.solana.com", label: CHAIN, base: 55, owners: WALLETS },
];

const CHAIN: &str = "a public blockchain node";
/// Desktop wallets (browser wallets pass as the browser).
const WALLETS: &[&str] = &["exodus.exe", "ledger live.exe", "trezor suite.exe", "frame.exe", "rabby.exe"];

/// Browsers can reach anything the user browses to.
pub const BROWSERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe",
    "iexplore.exe", "chromium.exe", "arc.exe", "librewolf.exe", "waterfox.exe", "floorp.exe", "zen.exe",
    "msedgewebview2.exe", "tor.exe", "firefox-esr.exe",
];

/// The most specific service `host` belongs to.
pub fn match_service(host: &str) -> Option<&'static Service> {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() { return None; }
    SERVICES.iter()
        .filter(|s| h == s.suffix || h.ends_with(&format!(".{}", s.suffix)))
        .max_by_key(|s| s.suffix.len())
}

/// Is `process` allowed to use `svc` without comment?
pub fn is_owner(svc: &Service, process: &str) -> bool {
    let p = process.trim().to_ascii_lowercase();
    BROWSERS.contains(&p.as_str()) || svc.owners.contains(&p.as_str())
}

/// What the app knows about the program that looked the name up.
#[derive(Debug, Clone)]
pub struct Looker<'a> {
    pub process: &'a str,
    /// Executable path ("" = unknown) — lookups wait here for its verdict.
    pub path:    &'a str,
    /// None = signature not known (yet).
    pub signed:  Option<bool>,
    /// The program's file was downloaded from the internet recently (D1).
    pub fresh_download: bool,
}

/// A finding: `loud` = alert; otherwise record quietly.
#[derive(Debug, Clone, PartialEq)]
pub struct WebServiceFinding {
    pub severity: u8,
    pub loud:     bool,
    pub service:  &'static str,
    pub detail:   String,
}

/// A lookup made before the program's signature was known.
#[derive(Debug, Clone)]
struct Pending {
    host:    String,
    process: String,
    path:    String,
    ts:      f64,
}

const MAX_PENDING: usize = 200;
const PENDING_SECS: f64 = 600.0;

#[derive(Default)]
pub struct WebServiceWatch {
    reported: HashSet<(String, &'static str)>,
    pending:  Vec<Pending>,
}

impl WebServiceWatch {
    pub fn new() -> Self { Self::default() }

    /// Judge one DNS lookup of `host` by `who` (at UNIX time `now`). Unknown
    /// resolvers (svchost, placeholders, empty) are never judged. A lookup by
    /// a program whose signature isn't known yet waits for `on_verdict`.
    pub fn observe(&mut self, host: &str, who: &Looker, now: f64) -> Option<WebServiceFinding> {
        let svc = match_service(host)?;
        let proc_l = who.process.trim().to_ascii_lowercase();
        if proc_l.is_empty() || proc_l == "svchost.exe"
            || crate::core::process_resolver::is_placeholder_name(&proc_l) { return None; }
        // A name passes only with a signature behind it, or when nothing is
        // known and there is no file to check: an unsigned "chrome.exe" in
        // Temp is not Chrome. A verdict still pending waits below, like any
        // other program's.
        if is_owner(svc, &proc_l) && (who.signed == Some(true) || (who.signed.is_none() && who.path.is_empty())) { return None; }
        if self.reported.contains(&(proc_l.clone(), svc.suffix)) { return None; }
        if who.signed.is_none() && !who.path.is_empty() {
            self.pending.retain(|p| now - p.ts < PENDING_SECS);
            if self.pending.len() >= MAX_PENDING { self.pending.remove(0); }
            self.pending.push(Pending { host: host.to_string(), process: who.process.to_string(), path: who.path.to_string(), ts: now });
            return None;
        }
        self.reported.insert((proc_l.clone(), svc.suffix));
        if self.reported.len() > 4000 { self.reported.clear(); }
        let unsigned = who.signed == Some(false);
        // PowerShell posting to a Telegram bot is signed by Microsoft: a
        // script host is judged by what it does, not by its signature.
        let script = crate::core::tracker::is_script_host(&proc_l);
        let mut sev = svc.base as u32;
        if unsigned || script { sev += 15; }
        if who.fresh_download { sev += 10; }
        let sev = sev.min(90) as u8;
        let whose = match who.signed {
            _ if script => "a script host: it runs whatever it is handed",
            Some(false) => "an unsigned program",
            Some(true) => "a signed program",
            None => "a program",
        };
        let why = if svc.label == CHAIN { "Some malware reads where to call home from a public blockchain, and this isn't a wallet app or a browser" }
                  else { "Stolen data is often sent out through services like this, and it isn't that service's own app or a browser" };
        let detail = format!(
            "WEB-SERVICE: {} ({}) looked up {} \u{2014} {}. {}{}",
            who.process, whose, host.trim().to_ascii_lowercase(), svc.label, why,
            if who.fresh_download { "; it was also downloaded recently" } else { "" });
        Some(WebServiceFinding { severity: sev, loud: unsigned || script, service: svc.label, detail })
    }

    /// The signature verdict for `path` landed: judge the lookups that waited.
    pub fn on_verdict(&mut self, path: &str, signed: bool, fresh_download: bool, now: f64) -> Vec<WebServiceFinding> {
        let (mine, rest): (Vec<Pending>, Vec<Pending>) = std::mem::take(&mut self.pending)
            .into_iter().partition(|p| p.path.eq_ignore_ascii_case(path));
        self.pending = rest;
        mine.into_iter()
            .filter(|p| now - p.ts < PENDING_SECS)
            .filter_map(|p| self.observe(&p.host, &Looker { process: &p.process, path: "", signed: Some(signed), fresh_download }, now))
            .collect()
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn who(p: &str, signed: Option<bool>) -> Looker<'_> { Looker { process: p, path: "", signed, fresh_download: false } }

    #[test]
    fn services_match_on_label_boundaries_and_most_specific_wins() {
        assert_eq!(match_service("api.telegram.org").unwrap().base, 70);
        assert_eq!(match_service("CDN.discordapp.com.").unwrap().label, "a Discord attachment store");
        assert_eq!(match_service("x.trycloudflare.com").unwrap().label, "a tunnel");
        assert!(match_service("notduckdns.org").is_none());
        assert!(match_service("telegram.org").is_none(), "only the bot API");
        assert!(match_service("").is_none());
    }

    #[test]
    fn an_owners_name_passes_only_with_a_signature() {
        let tmp = r"C:\Users\a\AppData\Local\Temp\telegram.exe";
        // Unsigned, wearing the owner's name: judged like any unsigned program.
        let mut w = WebServiceWatch::new();
        let f = w.observe("api.telegram.org", &Looker { process: "telegram.exe", path: tmp, signed: Some(false), fresh_download: false }, 0.0)
            .expect("an unsigned namesake is judged");
        assert!(f.severity >= 85, "{f:?}");
        // Verdict pending: it waits, and is judged when the verdict is "unsigned"…
        let mut w = WebServiceWatch::new();
        assert!(w.observe("api.telegram.org", &Looker { process: "telegram.exe", path: tmp, signed: None, fresh_download: false }, 0.0).is_none());
        assert_eq!(w.on_verdict(tmp, false, false, 1.0).len(), 1);
        // …and passes when it is signed.
        let mut w = WebServiceWatch::new();
        assert!(w.observe("api.telegram.org", &Looker { process: "telegram.exe", path: tmp, signed: None, fresh_download: false }, 0.0).is_none());
        assert!(w.on_verdict(tmp, true, false, 1.0).is_empty());
    }

    #[test]
    fn a_blockchain_node_is_judged_unless_a_wallet_or_browser_asks() {
        let mut w = WebServiceWatch::new();
        let f = w.observe("bsc-testnet-rpc.publicnode.com", &who("update.exe", Some(false)), 0.0).expect("judged");
        assert!(f.loud && f.severity == 70 && f.detail.contains("call home"), "{f:?}");
        assert!(w.observe("mainnet.infura.io", &who("chrome.exe", Some(true)), 0.0).is_none());
        assert!(w.observe("eth.llamarpc.com", &who("Exodus.exe", Some(true)), 0.0).is_none());
        assert!(match_service("binance.org").is_none(), "only the node hosts, not the exchange");
    }

    #[test]
    fn owners_and_browsers_are_never_judged() {
        let mut w = WebServiceWatch::new();
        assert!(w.observe("api.telegram.org", &who("Telegram.exe", Some(true)), 0.0).is_none());
        assert!(w.observe("discord.com", &who("chrome.exe", Some(true)), 0.0).is_none());
        assert!(w.observe("raw.githubusercontent.com", &who("git.exe", Some(true)), 0.0).is_none());
        assert!(w.observe("api.telegram.org", &who("svchost.exe", Some(true)), 0.0).is_none(), "unknown resolver");
        assert!(w.observe("api.telegram.org", &who("<exited>", None), 0.0).is_none());
    }

    #[test]
    fn a_signed_script_host_is_judged_by_what_it_does() {
        // PowerShell is signed by Microsoft; posting to a Telegram bot is still exfiltration-shaped.
        let mut w = WebServiceWatch::new();
        let f = w.observe("api.telegram.org", &who("powershell.exe", Some(true)), 0.0).expect("judged");
        assert!(f.loud && f.severity >= 85, "{:?}", f);
        assert!(f.detail.contains("script host"));
    }

    #[test]
    fn unsigned_non_owners_alert_once_and_signed_ones_stay_quiet() {
        let mut w = WebServiceWatch::new();
        let f = w.observe("api.telegram.org", &Looker { process: "update.exe", path: "", signed: Some(false), fresh_download: true }, 0.0).unwrap();
        assert_eq!((f.severity, f.loud), (90, true));
        assert!(f.detail.contains("downloaded recently"));
        assert!(w.observe("api.telegram.org", &who("update.exe", Some(false)), 0.0).is_none(), "once per program + service");
        let s = w.observe("raw.githubusercontent.com", &who("someapp.exe", Some(true)), 0.0).unwrap();
        assert!(!s.loud && s.severity == 45, "signed: quiet note only");
        // Signature not known yet: the lookup waits for the verdict.
        let pending = Looker { process: "helper.exe", path: r"C:\t\helper.exe", signed: None, fresh_download: false };
        assert!(w.observe("pastebin.com", &pending, 10.0).is_none());
        let f = w.on_verdict(r"c:\T\HELPER.EXE", false, false, 20.0);
        assert_eq!(f.len(), 1);
        assert!(f[0].loud && f[0].severity == 70, "unsigned once the verdict landed: {:?}", f[0]);
        assert!(w.on_verdict(r"C:\t\helper.exe", false, false, 30.0).is_empty(), "consumed");
    }
}
