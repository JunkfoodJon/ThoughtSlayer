//! Infrastructure typing — what *kind* of network an address belongs to
//! (INTELLIGENCE_BATCH2 C5).
//!
//! "AS14061 DigitalOcean, LLC" and "AS7922 Comcast Cable" are both just an
//! org name in the ORG column, but they mean very different things for a
//! connection: one is a server anyone can rent by the hour (where a lot of
//! malware control lives), the other is someone's home. This module turns
//! the GeoLite ASN field into a type:
//!
//! `CDN` · `CLOUD` (the big platforms' own data centres) · `HOSTING` (rented
//! servers / hosting) · `HOME` (consumer internet) · `MOBILE` · `EDU` · `VPN`.
//!
//! First a small table of well-known AS numbers, then the owner's name. It is
//! an offline best guess from the name — the UI says so — and it only ever
//! weighs *against* a connection for an unsigned program (see evidence.rs).

/// The kind of network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Infra {
    Cdn,
    Cloud,
    Hosting,
    Home,
    Mobile,
    Education,
    Vpn,
}

impl Infra {
    /// Short tag for the ORG column.
    pub fn tag(self) -> &'static str {
        match self {
            Infra::Cdn       => "CDN",
            Infra::Cloud     => "CLOUD",
            Infra::Hosting   => "HOSTING",
            Infra::Home      => "HOME",
            Infra::Mobile    => "MOBILE",
            Infra::Education => "EDU",
            Infra::Vpn       => "VPN",
        }
    }

    /// Plain words for the evidence panel and tooltips.
    pub fn plain(self) -> &'static str {
        match self {
            Infra::Cdn       => "a content-delivery network (copies of big sites, close to you)",
            Infra::Cloud     => "one of the big platforms' own data centres",
            Infra::Hosting   => "a rented server (hosting / VPS) \u{2014} anyone can rent one by the hour",
            Infra::Home      => "a home internet connection, not a company's servers",
            Infra::Mobile    => "a mobile phone network",
            Infra::Education => "a university or research network",
            Infra::Vpn       => "a VPN provider",
        }
    }
}

/// `("AS13335 Cloudflare, Inc.")` → the AS number, if the field has one.
pub fn asn_number(asn_field: &str) -> Option<u32> {
    let t = asn_field.trim();
    let digits: String = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t)
        .chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Well-known networks by AS number (checked before any name guess).
fn by_number(n: u32) -> Option<Infra> {
    Some(match n {
        // Content-delivery networks.
        13335 | 20940 | 16625 | 35994 | 54113 | 60068 | 22822 | 15133 | 2906 => Infra::Cdn,
        // The big platforms' own networks.
        15169 | 396982 | 19527 | 8075 | 16509 | 14618 | 32934 | 714 | 6185 | 31898 | 45102 | 132203 => Infra::Cloud,
        // Rent-a-server hosting.
        14061 | 16276 | 24940 | 63949 | 20473 | 51167 | 36351 | 197540 | 12876 | 8560 | 9009 | 46606
        | 26496 | 398101 => Infra::Hosting,
        // Consumer internet providers.
        7922 | 7018 | 701 | 22773 | 20115 | 11427 | 10796 | 12271 | 33363 | 5650 | 6128 | 3320 | 3209
        | 6830 | 5089 | 2856 | 3215 | 12322 | 5410 | 1136 | 3352 | 812 | 577 | 6327 => Infra::Home,
        // Mobile carriers.
        21928 | 22394 | 20057 => Infra::Mobile,
        _ => return None,
    })
}

/// Type of the network behind a GeoLite ASN field ("AS1234 Org Name").
pub fn classify(asn_field: &str) -> Option<Infra> {
    if asn_field.trim().is_empty() { return None; }
    if let Some(t) = asn_number(asn_field).and_then(by_number) { return Some(t); }
    let org = asn_field.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| org.contains(w));
    // Brands first (specific), generic words after.
    if has(&["cloudflare", "akamai", "fastly", "cdn77", "edgecast", "limelight", "stackpath", "bunnyway", "cdnetworks"]) {
        return Some(Infra::Cdn);
    }
    if has(&["amazon", "google", "microsoft", "oracle", "alibaba", "tencent", "apple inc", "facebook", "meta platforms"]) {
        return Some(Infra::Cloud);
    }
    if has(&["vpn", "mullvad", "proton ag", "surfshark", "private internet access", "packethub"]) {
        return Some(Infra::Vpn);
    }
    if has(&["university", "college", "universit", "research and education", "academic", "school district"]) {
        return Some(Infra::Education);
    }
    if has(&["hosting", "vps", "server", "datacenter", "data center", "data centre", "colocation", "hetzner", "ovh",
             "digitalocean", "linode", "vultr", "choopa", "contabo", "leaseweb", "m247", "scaleway", "ionos",
             "hostinger", "hostwinds", "kamatera", "psychz", "quadranet", "frantech", "colocrossing", "cloud"]) {
        return Some(Infra::Hosting);
    }
    if has(&["mobile", "wireless", "cellular"]) { return Some(Infra::Mobile); }
    if has(&["cable", "broadband", "fiber", "fibre", "dsl", "residential", "comcast", "charter comm", "spectrum",
             "cox comm", "centurylink", "frontier comm", "telekom", "virgin media", "british telecom"]) {
        return Some(Infra::Home);
    }
    None
}

/// Well-known anycast DNS resolvers: one address, answered from many cities.
const ANYCAST_RESOLVERS: &[&str] = &[
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2620:fe::fe", "2620:fe::9",
];

/// An address usually served from many cities at once — a CDN network or a
/// well-known anycast resolver. GeoIP can name only one place for it, so the
/// map says so rather than implying the server stands on that pin.
pub fn many_places(ip: &str, asn_field: &str) -> bool {
    let ip = crate::utils::net::normalize_ip(ip);
    ANYCAST_RESOLVERS.iter().any(|a| a.eq_ignore_ascii_case(&ip)) || classify(asn_field) == Some(Infra::Cdn)
}

/// The owner name of a GeoLite ASN field: "AS8075 Microsoft Corporation" →
/// "Microsoft Corporation".
pub fn asn_org(asn_field: &str) -> &str {
    let t = asn_field.trim();
    match t.split_once(' ') {
        Some((a, rest)) if a.len() > 2 && a.is_char_boundary(2) && a[..2].eq_ignore_ascii_case("as") && a[2..].bytes().all(|b| b.is_ascii_digit()) => rest.trim(),
        _ => t,
    }
}

/// The distinctive word of a publisher name ("Microsoft Corporation (Store
/// package)" → "microsoft"): its first word of ≥ 4 letters that isn't a
/// legal form.
fn brand(publisher: &str) -> Option<String> {
    const LEGAL: &[&str] = &["inc", "incorporated", "llc", "ltd", "limited", "corp", "corporation", "company", "gmbh", "plc"];
    publisher.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .find(|t| t.len() >= 4 && !LEGAL.contains(t))
        .map(str::to_string)
}

/// The publisher's own domains, for the brands that also rent out space on
/// their network. Only names customers can't get a host under: no
/// `cloudapp.azure.com`, `windows.net`, `amazonaws.com`, `googleusercontent.com`,
/// `appspot.com` or `workers.dev`. Any other brand: `<brand>.com` only.
fn own_domains(brand: &str) -> &'static [&'static str] {
    match brand {
        "microsoft" => &["microsoft.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net",
                         "microsoftonline.com", "msedge.net", "msn.com", "bing.com", "skype.com", "xboxlive.com",
                         "msftconnecttest.com"],
        "google"    => &["google.com", "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com", "youtube.com", "googlevideo.com"],
        "amazon"    => &["amazon.com", "a2z.com", "media-amazon.com"],
        "apple"     => &["apple.com", "icloud.com", "mzstatic.com"],
        "facebook" | "meta" => &["facebook.com", "fbcdn.net", "instagram.com", "whatsapp.net"],
        "cloudflare" => &["cloudflare.com", "cloudflareclient.com", "cloudflare-dns.com"],
        _ => &[],
    }
}

/// `host` is `domain` itself or a name under it (never a substring of a label).
fn under_domain(host: &str, domain: &str) -> bool {
    host == domain || host.strip_suffix(domain).map_or(false, |rest| rest.ends_with('.'))
}

/// Publisher ↔ destination affinity (C4): is a program signed by `signer`
/// talking to its publisher's *own* network? Names must match
/// (`same_publisher`). On networks anyone can rent space in — the big clouds,
/// hosting, CDNs — the name alone proves nothing (a Microsoft-signed tool can
/// reach an attacker's Azure VM), so the program must also have looked up a
/// host under one of the publisher's own domains (`own_domains`; a label
/// that merely contains the brand, `microsoft-update.<region>.cloudapp.azure.com`,
/// is not one — BATCH4 audit #12). Returns the network owner's name.
pub fn publisher_affinity(signer: &str, asn_field: &str, resolved_host: Option<&str>) -> Option<String> {
    let signer = signer.trim();
    let org = asn_org(asn_field);
    if signer.is_empty() || org.is_empty() { return None; }
    if !crate::core::signer_ledger::same_publisher(org, signer) { return None; }
    let rentable = matches!(classify(asn_field), Some(Infra::Cloud | Infra::Hosting | Infra::Cdn));
    if rentable {
        let b = brand(signer)?;
        let host = resolved_host?.trim().trim_end_matches('.').to_ascii_lowercase();
        let fallback = format!("{}.com", b);
        let own = own_domains(&b);
        let mine = if own.is_empty() { under_domain(&host, &fallback) } else { own.iter().any(|d| under_domain(&host, d)) };
        if !mine { return None; }
    }
    Some(org.to_string())
}

/// Programs for which talking straight to home connections is ordinary:
/// browsers (WebRTC), calls, games and peer-to-peer apps.
pub fn peer_to_peer_program(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    crate::core::webservice::BROWSERS.contains(&n.as_str())
        || ["qbittorrent.exe", "utorrent.exe", "bittorrent.exe", "transmission-qt.exe", "deluge.exe",
            "steam.exe", "steamwebhelper.exe", "discord.exe", "ms-teams.exe", "teams.exe", "zoom.exe",
            "skype.exe", "telegram.exe", "whatsapp.exe", "signal.exe", "parsecd.exe", "moonlight.exe",
            "sunshine.exe", "tailscaled.exe", "zerotier-one_x64.exe", "anydesk.exe", "rustdesk.exe",
            "syncthing.exe", "resilio sync.exe", "plex media server.exe", "epicgameslauncher.exe"]
            .contains(&n.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn many_places_means_cdn_or_anycast_resolver() {
        assert!(many_places("151.101.193.91", "AS54113 Fastly, Inc."));
        assert!(many_places("23.213.232.233", "AS20940 Akamai International B.V."));
        assert!(many_places("8.8.8.8", "AS15169 Google LLC"), "a resolver, though Google is CLOUD");
        assert!(many_places("::ffff:1.1.1.1", ""), "IPv4-mapped form");
        assert!(!many_places("34.149.66.165", "AS396982 Google LLC"), "an ordinary cloud address");
        assert!(!many_places("160.79.104.10", "AS399358 Anthropic, PBC"));
        assert!(!many_places("", ""));
    }

    #[test]
    fn well_known_numbers_win_over_names() {
        assert_eq!(classify("AS13335 Cloudflare, Inc."), Some(Infra::Cdn));
        assert_eq!(classify("AS8075 Microsoft Corporation"), Some(Infra::Cloud));
        assert_eq!(classify("AS14061 DigitalOcean, LLC"), Some(Infra::Hosting));
        assert_eq!(classify("AS7922 Comcast Cable Communications, LLC"), Some(Infra::Home));
        assert_eq!(classify("AS21928 T-Mobile USA, Inc."), Some(Infra::Mobile));
        assert_eq!(classify("AS399358 Anthropic, PBC"), None, "unknown company: no guess");
    }

    #[test]
    fn names_are_a_fallback() {
        assert_eq!(classify("AS64512 Example Hosting Ltd"), Some(Infra::Hosting));
        assert_eq!(classify("AS64513 Big River Broadband"), Some(Infra::Home));
        assert_eq!(classify("AS64514 State University"), Some(Infra::Education));
        assert_eq!(classify("AS64515 SomeVPN Networks"), Some(Infra::Vpn));
        assert_eq!(classify("AS64516 Acme Wireless"), Some(Infra::Mobile));
        assert_eq!(classify("AS64517 Tencent Cloud Computing"), Some(Infra::Cloud), "brand before the word 'cloud'");
        assert_eq!(classify(""), None);
        assert_eq!(asn_number("AS15169 Google LLC"), Some(15169));
        assert_eq!(asn_number("Google"), None);
    }

    #[test]
    fn publisher_affinity_needs_names_and_on_clouds_its_own_domain() {
        // A company's own (non-rentable) network: the name is enough.
        assert_eq!(publisher_affinity("Anthropic, PBC", "AS399358 Anthropic, PBC", None).as_deref(), Some("Anthropic, PBC"));
        assert_eq!(publisher_affinity("Valve Corp.", "AS32590 Valve Corporation", None).as_deref(), Some("Valve Corporation"));
        // Microsoft's network is also Azure, where anyone rents servers:
        // only with a lookup in Microsoft's own domain.
        assert!(publisher_affinity("Microsoft Windows", "AS8075 Microsoft Corporation", None).is_none());
        assert!(publisher_affinity("Microsoft Windows", "AS8075 Microsoft Corporation", Some("evil.cloudapp.net")).is_none(),
            "an attacker's Azure VM is not Microsoft's own network");
        assert!(publisher_affinity("Microsoft Corporation (Store package)", "AS8075 Microsoft Corporation",
            Some("settings-win.data.microsoft.com")).is_some());
        assert!(publisher_affinity("Google LLC", "AS15169 Google LLC", Some("www.google.com")).is_some());
        // A label that only contains the brand is not the brand's domain (audit #12).
        for host in ["microsoft-update.westus.cloudapp.azure.com", "microsoft.com.evil.net", "notmicrosoft.com",
                     "x.blob.core.windows.net"] {
            assert!(publisher_affinity("Microsoft Windows", "AS8075 Microsoft Corporation", Some(host)).is_none(), "{host}");
        }
        assert!(publisher_affinity("Microsoft Windows", "AS8075 Microsoft Corporation", Some("microsoft.com.")).is_some());
        assert!(publisher_affinity("Oracle America, Inc.", "AS31898 Oracle Corporation", Some("updates.oracle.com")).is_some());
        assert!(publisher_affinity("Oracle America, Inc.", "AS31898 Oracle Corporation", Some("oracle-cdn.oraclecloud.com")).is_none());
        // Different companies, or nothing to compare.
        assert!(publisher_affinity("Google LLC", "AS399358 Anthropic, PBC", None).is_none());
        assert!(publisher_affinity("", "AS399358 Anthropic, PBC", None).is_none());
        assert_eq!(asn_org("AS8075 Microsoft Corporation"), "Microsoft Corporation");
        assert_eq!(asn_org("Microsoft Corporation"), "Microsoft Corporation");
    }

    #[test]
    fn peer_to_peer_programs_are_known() {
        assert!(peer_to_peer_program("Discord.exe"));
        assert!(peer_to_peer_program("chrome.exe"));
        assert!(!peer_to_peer_program("svchost.exe"));
    }
}
