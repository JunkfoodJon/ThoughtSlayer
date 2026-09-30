//! Download provenance — Mark-of-the-Web (INTELLIGENCE_BATCH2_PLAN D1,
//! ATT&CK T1204.002 "User Execution: Malicious File").
//!
//! Windows tags every file a browser (or Outlook, Teams, …) saves from the
//! internet with a small NTFS alternate data stream, `:Zone.Identifier`:
//!
//! ```text
//! [ZoneTransfer]
//! ZoneId=3
//! ReferrerUrl=https://example.com/page
//! HostUrl=https://files.example.com/tool.exe
//! ```
//!
//! It is read with a plain file open of `"<path>:Zone.Identifier"` — no FFI,
//! no network, one tiny read per executable per session on the background
//! file-intel worker. For a program that just went online it answers the
//! question no other signal can: *where did this come from, and when?*
//!
//! - An **unsigned** program from the internet zone making its first public
//!   connection is reported once, ever (FRESH-DOWNLOAD). Severity rises when
//!   it arrived within the hour, lives in a user-writable folder, or came from
//!   a host type malware favours (raw IP, paste sites, chat attachment CDNs,
//!   raw code hosts, file drops, tunnels).
//! - A **signed** download never alerts; it becomes an evidence line.
//!
//! Only the *host* of a URL is ever shown or stored — paths and query strings
//! can carry tokens. Limitations (stated in the Field Guide): archivers that
//! don't propagate the mark, and files copied from USB/network, carry no MOTW.

use crate::core::identity::PathClass;

/// Internet zone and above (3 = Internet, 4 = Restricted sites).
pub const ZONE_INTERNET: u8 = 3;

/// The parsed `Zone.Identifier` stream.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Motw {
    pub zone:          u8,
    /// Host of the download URL, lower-case ("" = not recorded).
    pub host:          String,
    /// Host of the page the download started from ("" = not recorded).
    pub referrer_host: String,
}

impl Motw {
    pub fn from_internet(&self) -> bool { self.zone >= ZONE_INTERNET }
}

/// Parse a `Zone.Identifier` stream. Tolerates a UTF-8 BOM, CRLF, spacing,
/// key case and missing keys; `None` when there is no usable ZoneId.
pub fn parse_zone_identifier(text: &str) -> Option<Motw> {
    let text = text.trim_start_matches('\u{feff}');
    let mut zone: Option<u8> = None;
    let mut host = String::new();
    let mut referrer = String::new();
    for line in text.lines() {
        let line = line.trim();
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
        match k.as_str() {
            "zoneid" => zone = v.parse::<u8>().ok(),
            "hosturl" => host = url_host(v),
            "referrerurl" => referrer = url_host(v),
            _ => {}
        }
    }
    zone.map(|zone| Motw { zone, host, referrer_host: referrer })
}

/// Read the Mark-of-the-Web of `path`, if it has one.
pub fn read_motw(path: &str) -> Option<Motw> {
    if path.trim().is_empty() { return None; }
    // A tiny stream; refuse anything absurd rather than read it.
    let ads = format!("{}:Zone.Identifier", path.trim());
    let meta = std::fs::metadata(&ads).ok()?;
    if meta.len() > 16 * 1024 { return None; }
    let bytes = std::fs::read(&ads).ok()?;
    parse_zone_identifier(&String::from_utf8_lossy(&bytes))
}

/// File creation time as UNIX seconds.
pub fn created_unix(path: &str) -> Option<f64> {
    std::fs::metadata(path).ok()?
        .created().ok()?
        .duration_since(std::time::UNIX_EPOCH).ok()
        .map(|d| d.as_secs_f64())
}

/// The host part of a URL, lower-case, without port or credentials.
/// "about:internet", "" and non-URLs give "".
pub fn url_host(url: &str) -> String {
    let u = url.trim();
    let Some((scheme, rest)) = u.split_once("://") else { return String::new() };
    if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || c == '+' || c == '-' || c == '.') {
        return String::new();
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(stripped) = authority.strip_prefix('[') {
        stripped.split(']').next().unwrap_or("").to_string() // [v6]:port
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Hosts malware is commonly served from, with a plain label.
pub fn risky_host(host: &str) -> Option<&'static str> {
    let h = host.trim().to_ascii_lowercase();
    if h.is_empty() { return None; }
    if h.parse::<std::net::IpAddr>().is_ok() { return Some("a raw internet address"); }
    const TABLE: &[(&str, &str)] = &[
        ("cdn.discordapp.com", "a chat attachment link"), ("media.discordapp.net", "a chat attachment link"),
        ("discord.com", "a chat attachment link"), ("t.me", "a chat link"),
        ("api.telegram.org", "a chat bot"), ("pastebin.com", "a paste site"), ("paste.ee", "a paste site"),
        ("hastebin.com", "a paste site"), ("rentry.co", "a paste site"),
        ("raw.githubusercontent.com", "a raw code host"), ("gist.githubusercontent.com", "a raw code host"),
        ("objects.githubusercontent.com", "a code host's file storage"),
        ("bitbucket.org", "a code host"), ("gitlab.com", "a code host"),
        ("transfer.sh", "a file drop"), ("file.io", "a file drop"), ("gofile.io", "a file drop"),
        ("anonfiles.com", "a file drop"), ("mega.nz", "a file drop"), ("mediafire.com", "a file drop"),
        ("dropbox.com", "a file-sharing link"), ("dl.dropboxusercontent.com", "a file-sharing link"),
        ("drive.google.com", "a file-sharing link"), ("drive.usercontent.google.com", "a file-sharing link"),
        ("onedrive.live.com", "a file-sharing link"), ("1drv.ms", "a file-sharing link"),
        ("ngrok.io", "a tunnel"), ("ngrok-free.app", "a tunnel"), ("trycloudflare.com", "a tunnel"),
        ("loca.lt", "a tunnel"), ("serveo.net", "a tunnel"),
        ("duckdns.org", "a dynamic-DNS name"), ("no-ip.com", "a dynamic-DNS name"),
        ("ddns.net", "a dynamic-DNS name"), ("hopto.org", "a dynamic-DNS name"),
        ("workers.dev", "a free hosting subdomain"), ("pages.dev", "a free hosting subdomain"),
        ("glitch.me", "a free hosting subdomain"), ("000webhostapp.com", "a free hosting subdomain"),
    ];
    TABLE.iter()
        .find(|(d, _)| h == *d || h.ends_with(&format!(".{}", d)))
        .map(|(_, label)| *label)
}

/// What the caller knows about the program when it first goes online.
#[derive(Debug, Clone)]
pub struct DownloadCase<'a> {
    pub signed:   bool,
    pub class:    PathClass,
    pub motw:     &'a Motw,
    /// Seconds since the file was created, if known.
    pub age_secs: Option<f64>,
}

/// A FRESH-DOWNLOAD finding.
#[derive(Debug, Clone, PartialEq)]
pub struct DownloadFinding {
    pub severity: u8,
    /// Plain reasons that raised the severity ("arrived 4 min ago", …).
    pub notes:    Vec<String>,
}

/// Judge a program's first public connection against its MOTW. Signed
/// downloads and anything outside the internet zone never alert.
pub fn judge_download(c: &DownloadCase) -> Option<DownloadFinding> {
    if c.signed || !c.motw.from_internet() { return None; }
    let mut sev: u32 = 55;
    let mut notes = Vec::new();
    if let Some(a) = c.age_secs.filter(|a| *a < 3600.0) {
        sev += 10;
        notes.push(format!("arrived {} ago", if a < 90.0 { "moments".to_string() } else { format!("{} min", (a / 60.0).round() as u64) }));
    }
    if c.class.user_writable() {
        sev += 10;
        notes.push(format!("runs from {}", c.class.label()));
    }
    if let Some(label) = risky_host(&c.motw.host) {
        sev += 10;
        notes.push(format!("served from {}", label));
    }
    if c.motw.zone >= 4 { sev += 5; notes.push("from a site Windows marks as restricted".into()); }
    Some(DownloadFinding { severity: sev.min(85) as u8, notes })
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_stream_windows_writes() {
        let t = "\u{feff}[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://www.example.com/downloads?id=1\r\nHostUrl=https://files.example.com:8443/a/tool.exe?token=SECRET\r\n";
        let m = parse_zone_identifier(t).unwrap();
        assert_eq!(m, Motw { zone: 3, host: "files.example.com".into(), referrer_host: "www.example.com".into() });
        assert!(m.from_internet());
        // Spacing, case, missing keys, junk.
        let m = parse_zone_identifier("[zonetransfer]\n  zoneid = 4 \nnonsense\nHostUrl=about:internet").unwrap();
        assert_eq!((m.zone, m.host.as_str()), (4, ""));
        assert!(parse_zone_identifier("[ZoneTransfer]\nHostUrl=https://x.com/").is_none(), "no ZoneId");
        assert!(parse_zone_identifier("ZoneId=abc").is_none());
        assert!(!parse_zone_identifier("ZoneId=2").unwrap().from_internet(), "trusted sites");
    }

    #[test]
    fn url_host_keeps_only_the_host() {
        assert_eq!(url_host("https://User:pw@Files.Example.COM:443/x?q=1#f"), "files.example.com");
        assert_eq!(url_host("http://[2001:db8::1]:8080/a"), "2001:db8::1");
        assert_eq!(url_host("http://203.0.113.9/a.exe"), "203.0.113.9");
        assert_eq!(url_host("https://example.com."), "example.com");
        assert_eq!(url_host("about:internet"), "");
        assert_eq!(url_host("not a url"), "");
        assert_eq!(url_host(""), "");
    }

    #[test]
    fn risky_hosts_are_labelled() {
        assert_eq!(risky_host("203.0.113.9"), Some("a raw internet address"));
        assert_eq!(risky_host("cdn.discordapp.com"), Some("a chat attachment link"));
        assert_eq!(risky_host("abc.trycloudflare.com"), Some("a tunnel"));
        assert_eq!(risky_host("x.duckdns.org"), Some("a dynamic-DNS name"));
        assert_eq!(risky_host("notduckdns.org"), None, "suffix must be a whole label");
        assert_eq!(risky_host("dl.google.com"), None);
        assert_eq!(risky_host(""), None);
    }

    #[test]
    fn severity_table() {
        let m = Motw { zone: 3, host: "cdn.discordapp.com".into(), referrer_host: String::new() };
        let worst = judge_download(&DownloadCase { signed: false, class: PathClass::Downloads, motw: &m, age_secs: Some(120.0) }).unwrap();
        assert_eq!(worst.severity, 85);
        assert_eq!(worst.notes.len(), 3);
        assert!(worst.notes[0].contains("2 min"));
        let plain = Motw { zone: 3, host: "vendor.example".into(), referrer_host: String::new() };
        let base = judge_download(&DownloadCase { signed: false, class: PathClass::UserPrograms, motw: &plain, age_secs: Some(90_000.0) }).unwrap();
        assert_eq!(base.severity, 55);
        assert!(base.notes.is_empty());
        assert!(judge_download(&DownloadCase { signed: true, class: PathClass::Downloads, motw: &m, age_secs: Some(1.0) }).is_none(), "signed never alerts");
        let intranet = Motw { zone: 1, ..Default::default() };
        assert!(judge_download(&DownloadCase { signed: false, class: PathClass::Temp, motw: &intranet, age_secs: None }).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn reads_a_real_alternate_data_stream() {
        let p = std::env::temp_dir().join(format!("ts_motw_{}.exe", std::process::id()));
        std::fs::write(&p, b"MZ").unwrap();
        let ps = p.to_string_lossy().to_string();
        assert!(read_motw(&ps).is_none(), "no stream yet");
        // Writing a named stream works on NTFS temp dirs; skip quietly elsewhere (FAT, ReFS without ADS).
        if std::fs::write(format!("{}:Zone.Identifier", ps), "[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://dl.example.org/x.exe\r\n").is_ok() {
            let m = read_motw(&ps).expect("stream readable");
            assert_eq!((m.zone, m.host.as_str()), (3, "dl.example.org"));
        }
        assert!(created_unix(&ps).is_some());
        let _ = std::fs::remove_file(&p);
    }
}
