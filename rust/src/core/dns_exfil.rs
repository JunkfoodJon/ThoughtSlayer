//! DNS tunneling / exfiltration detection (ROADMAP.md #5, rides on #1 ETW).
//!
//! Consumes forward DNS queries (`core::etw::EtwEvent::DnsQuery`) and
//! aggregates them per **registrable domain** (eTLD+1). Tunneling tools
//! (iodine, dnscat2, and friends) encode payload bytes into the subdomain
//! labels of queries against one attacker-controlled domain, burning through
//! many unique, high-entropy, often-long labels to exfiltrate data — a
//! pattern IP blocklists never see, since every individual query resolves
//! to a legitimate-looking authoritative nameserver.
//!
//! Flags a domain only once its query pattern crosses volume + uniqueness +
//! entropy + label-length thresholds together (not any single one), inside
//! a rolling window — string ops only, no regex, no external crate.
//!
//! Also home to `DgaDetector` (DETECTION_BATCH1 #3, T1568.002): one process
//! burning through failed lookups of machine-generated domain names.

use std::collections::{HashMap, HashSet};

// ── eTLD+1 extraction ────────────────────────────────────────────────

/// Curated multi-part-TLD subset (NOT the full Public Suffix List) so eTLD+1
/// extraction doesn't collapse e.g. "example.co.uk" down to "co.uk".
const MULTI_PART_TLDS: &[&str] = &[
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "ltd.uk", "plc.uk",
    "com.au", "net.au", "org.au", "gov.au", "edu.au",
    "co.nz", "co.jp", "co.kr", "co.in", "co.za",
    "com.br", "com.cn", "com.mx", "com.tr", "com.sg",
];

/// Extract the registrable domain (eTLD+1) from a hostname: the last two
/// labels, or the last three if the last two match a known multi-part TLD.
/// Single-label / empty input is returned as-is (nothing to strip).
pub fn etld1(hostname: &str) -> String {
    let h = hostname.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = h.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 2 { return h; }
    let last_two = labels[labels.len() - 2..].join(".");
    if labels.len() >= 3 && MULTI_PART_TLDS.contains(&last_two.as_str()) {
        labels[labels.len() - 3..].join(".")
    } else {
        last_two
    }
}

/// The portion of `hostname` in front of its registrable domain (e.g.
/// "a.b" for "a.b.example.com" against "example.com"). Empty if the query
/// IS the registrable domain (no subdomain).
fn subdomain_part(hostname: &str, registrable: &str) -> String {
    let h = hostname.trim_end_matches('.').to_ascii_lowercase();
    h.strip_suffix(registrable)
        .and_then(|rest| rest.strip_suffix('.'))
        .unwrap_or("")
        .to_string()
}

// ── Shannon entropy ──────────────────────────────────────────────────

/// Shannon entropy (bits/char) of a string's character distribution.
/// Random base32/base64-ish tunneling payloads sit near the alphabet's
/// theoretical max (~4-5 bits/char); ordinary hostname labels/words sit
/// well below that (~2.5-3.3 for typical English-ish text).
pub fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() { return 0.0; }
    let mut counts: HashMap<char, u32> = HashMap::new();
    for c in s.chars() { *counts.entry(c).or_insert(0) += 1; }
    let n = s.chars().count() as f64;
    counts.values().fold(0.0, |acc, &c| {
        let p = c as f64 / n;
        acc - p * p.log2()
    })
}

// ── Per-domain rolling aggregate ─────────────────────────────────────

const WINDOW_SECS: f64 = 600.0;        // 10-minute rolling window per domain
const MIN_QUERIES_TO_FLAG: u64 = 20;
const MIN_UNIQUE_TO_FLAG: usize = 15;
const ENTROPY_THRESHOLD: f64 = 3.6;    // bits/char
const LABEL_LEN_THRESHOLD: usize = 30; // a legit hostname label is rarely this long

/// Domains that legitimately generate high-volume, entropy-looking
/// subdomain traffic (CDNs, cloud infra, telemetry) — substring match
/// against the eTLD+1, mirrors `honeypot.rs`'s `safe_asn` allowlist idea.
/// Kept as a hardcoded default list (not a config file) to control scope;
/// extend here if a legitimate service starts false-positiving.
/// Registrable domains (eTLD+1) of big CDNs and clouds whose subdomains look
/// random by design. Matched exactly: a substring let `evil-akamai.xyz` through.
const SAFE_DOMAINS: &[&str] = &[
    "akamai.net", "akamaiedge.net", "akamaihd.net", "akamaized.net", "akamaitechnologies.com",
    "akamaitech.net", "akadns.net", "cloudfront.net", "amazonaws.com", "googleapis.com",
    "googleusercontent.com", "gstatic.com", "windowsupdate.com", "microsoft.com",
    "office.com", "office365.com", "azureedge.net", "azure.com", "cloudflare.com",
    "fastly.net", "edgekey.net", "edgesuite.net", "doubleclick.net", "msftconnecttest.com",
];

struct DomainAgg {
    window_start: f64,
    query_count: u64,
    unique_subdomains: HashSet<String>,
    max_label_entropy: f64,
    max_label_len: usize,
    flagged: bool,
}

impl DomainAgg {
    fn new(now: f64) -> Self {
        Self {
            window_start: now, query_count: 0, unique_subdomains: HashSet::new(),
            max_label_entropy: 0.0, max_label_len: 0, flagged: false,
        }
    }
}

/// Aggregates forward DNS queries per eTLD+1 and flags domains whose query
/// pattern looks like DNS tunneling.
pub struct DnsExfilDetector {
    domains: HashMap<String, DomainAgg>,
}

impl DnsExfilDetector {
    pub fn new() -> Self { Self { domains: HashMap::new() } }

    /// Forget domains whose window lapsed (they were kept forever — one entry
    /// per registrable domain ever queried).
    pub fn prune(&mut self, now: f64) {
        self.domains.retain(|_, agg| now - agg.window_start <= WINDOW_SECS * 2.0);
    }

    fn is_safe_domain(registrable: &str) -> bool {
        is_safe_domain(registrable)
    }

    /// Observe one completed DNS query. Returns `Some(detail)` the moment
    /// this domain's rolling-window aggregate first crosses every exfil
    /// threshold together; stays silent (already flagged) until the window
    /// rolls over and a fresh burst re-crosses them.
    pub fn observe(&mut self, query: &str, now: f64) -> Option<String> {
        let registrable = etld1(query);
        if registrable.is_empty() || !registrable.contains('.') || Self::is_safe_domain(&registrable) {
            return None;
        }
        let sub = subdomain_part(query, &registrable);

        let agg = self.domains.entry(registrable.clone()).or_insert_with(|| DomainAgg::new(now));
        if now - agg.window_start > WINDOW_SECS {
            *agg = DomainAgg::new(now);
        }
        agg.query_count += 1;
        if !sub.is_empty() {
            agg.unique_subdomains.insert(sub.clone());
            // Score the longest single label, not the whole dotted string —
            // tunneling tools cram entropy into one label at a time.
            for label in sub.split('.') {
                let e = shannon_entropy(label);
                if label.len() > agg.max_label_len { agg.max_label_len = label.len(); }
                if e > agg.max_label_entropy { agg.max_label_entropy = e; }
            }
        }

        if agg.flagged { return None; }
        let looks_tunneled = agg.query_count >= MIN_QUERIES_TO_FLAG
            && agg.unique_subdomains.len() >= MIN_UNIQUE_TO_FLAG
            && agg.max_label_entropy >= ENTROPY_THRESHOLD
            && agg.max_label_len >= LABEL_LEN_THRESHOLD;
        if looks_tunneled {
            agg.flagged = true;
            return Some(format!(
                "{} \u{2014} {} queries, {} unique subdomains, entropy {:.1} bits/char, longest label {} chars",
                registrable, agg.query_count, agg.unique_subdomains.len(),
                agg.max_label_entropy, agg.max_label_len,
            ));
        }
        None
    }
}

impl Default for DnsExfilDetector {
    fn default() -> Self { Self::new() }
}

fn is_safe_domain(registrable: &str) -> bool {
    let r = registrable.trim().trim_end_matches('.').to_ascii_lowercase();
    SAFE_DOMAINS.iter().any(|s| r == *s)
}

// ── DGA / NXDOMAIN burst ─────────────────────────────────────────────

const DGA_WINDOW_SECS: f64 = 120.0;
const DGA_MIN_DISTINCT: usize = 8;
const DGA_MIN_GENERATED_FRAC: f64 = 0.6;
const DGA_REALERT_SECS: f64 = 600.0;
const DGA_MAX_DOMAINS_PER_KEY: usize = 256;
const DGA_MAX_KEYS: usize = 512;

/// The most common English letter pairs. A generated label rarely hits them;
/// words, brands and abbreviations built from words usually do.
const COMMON_BIGRAMS: &[&str] = &[
    "th", "he", "in", "er", "an", "re", "on", "at", "en", "nd", "ti", "es", "or",
    "te", "of", "ed", "is", "it", "al", "ar", "st", "to", "nt", "ng", "se", "ha",
    "as", "ou", "io", "le", "ve", "co", "me", "de", "hi", "ri", "ro", "ic", "ne",
    "ea", "ra", "ce", "li", "ch", "ll", "be", "ma", "si", "om", "ur",
];

/// Does this DNS label look machine-generated? Scores six independent cues
/// and needs two. Entropy alone can't do it: a label of length L has at most
/// log2(L) bits/char, so a "≥ 3.5 bits" rule never fires below 12 characters
/// — where most DGA output lives. Calibrated offline against 142 real
/// registrable names (5.6 % flagged) and random a-z / a-z0-9 labels of 8–16
/// chars (78–93 % flagged); the burst rule then needs ≥ 60 % of ≥ 8 distinct
/// failures, which a legitimate process essentially never reaches.
pub fn looks_generated(label: &str) -> bool {
    let l: String = label.to_ascii_lowercase().chars().filter(|c| *c != '-').collect();
    let n = l.chars().count();
    if n < 8 || label.to_ascii_lowercase().starts_with("xn--") {
        return false; // too short to judge, or an IDN (punycode is meant to look like this)
    }
    let bytes = l.as_bytes();
    let letters = bytes.iter().filter(|b| b.is_ascii_alphabetic()).count();
    let digits = bytes.iter().filter(|b| b.is_ascii_digit()).count();
    let (mut pairs, mut common) = (0usize, 0usize);
    for w in bytes.windows(2) {
        if w[0].is_ascii_alphabetic() && w[1].is_ascii_alphabetic() {
            pairs += 1;
            if COMMON_BIGRAMS.iter().any(|b| b.as_bytes() == w) { common += 1; }
        }
    }
    let common_frac = if pairs == 0 { 1.0 } else { common as f64 / pairs as f64 };
    let vowels = bytes.iter().filter(|b| b"aeiou".contains(b)).count();
    let vowel_frac = if letters == 0 { 0.0 } else { vowels as f64 / letters as f64 };
    let (mut run, mut max_run) = (0usize, 0usize);
    for b in bytes {
        if b.is_ascii_alphabetic() && !b"aeiouy".contains(b) { run += 1; max_run = max_run.max(run); } else { run = 0; }
    }
    let h = shannon_entropy(&l);
    let h_max = (n.min(36) as f64).log2();

    let cues = [
        common_frac <= 0.15,               // few English letter pairs
        vowel_frac < 0.25,                 // too few vowels to pronounce
        max_run >= 4,                      // long consonant cluster
        digits >= 2 && digits < n,         // digits mixed into letters
        h_max > 0.0 && h / h_max >= 0.95,  // near-maximal character diversity
        h >= 3.5,                          // high absolute entropy (long labels)
    ];
    cues.iter().filter(|c| **c).count() >= 2
}

/// What a flagged burst looked like, for the alert text.
#[derive(Debug, Clone)]
pub struct DgaFinding {
    pub failed:    usize,
    pub generated: usize,
    pub samples:   Vec<String>,
}

/// Per-process burst of failed (NXDOMAIN) lookups of distinct, random-looking
/// registrable domains. Keyed by pid; the caller maps an unknown resolver
/// (svchost / pid ≤ 4) to key 0.
pub struct DgaDetector {
    per_key:    HashMap<u32, HashMap<String, (f64, bool)>>, // registrable → (last ts, generated)
    last_alert: HashMap<u32, f64>,
}

impl DgaDetector {
    pub fn new() -> Self { Self { per_key: HashMap::new(), last_alert: HashMap::new() } }

    /// Record one NXDOMAIN for `query` by `key`. Returns a finding the moment
    /// the key's window crosses the burst rule (then quiet for
    /// `DGA_REALERT_SECS`).
    pub fn observe_failure(&mut self, key: u32, query: &str, now: f64) -> Option<DgaFinding> {
        let q = query.trim_end_matches('.').to_ascii_lowercase();
        let registrable = etld1(&q);
        // Single labels (browser intranet probes), local/reverse zones and
        // allow-listed infrastructure are never DGA evidence.
        if !registrable.contains('.') || is_safe_domain(&registrable)
            || [".local", ".lan", ".internal", ".home", ".arpa", ".localdomain", ".corp"]
                .iter().any(|z| registrable.ends_with(z))
        {
            return None;
        }
        let label = registrable.split('.').next().unwrap_or("");
        let generated = looks_generated(label);

        if !self.per_key.contains_key(&key) && self.per_key.len() >= DGA_MAX_KEYS {
            self.prune(now);
            if self.per_key.len() >= DGA_MAX_KEYS { return None; } // saturated: drop, stay bounded
        }
        let agg = self.per_key.entry(key).or_default();
        agg.retain(|_, (ts, _)| now - *ts <= DGA_WINDOW_SECS);
        if agg.len() >= DGA_MAX_DOMAINS_PER_KEY && !agg.contains_key(&registrable) { return None; }
        agg.insert(registrable, (now, generated));

        let failed = agg.len();
        let gen = agg.values().filter(|(_, g)| *g).count();
        if failed < DGA_MIN_DISTINCT || (gen as f64) < DGA_MIN_GENERATED_FRAC * failed as f64 {
            return None;
        }
        if self.last_alert.get(&key).map_or(false, |&t| now - t < DGA_REALERT_SECS) {
            return None;
        }
        self.last_alert.insert(key, now);
        let mut samples: Vec<(f64, String)> = agg.iter()
            .filter(|(_, (_, g))| *g)
            .map(|(d, (t, _))| (*t, d.clone()))
            .collect();
        samples.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        Some(DgaFinding { failed, generated: gen, samples: samples.into_iter().take(4).map(|(_, d)| d).collect() })
    }

    /// Drop windows that have gone quiet and expired re-alert holds.
    pub fn prune(&mut self, now: f64) {
        self.per_key.retain(|_, m| {
            m.retain(|_, (ts, _)| now - *ts <= DGA_WINDOW_SECS);
            !m.is_empty()
        });
        self.last_alert.retain(|_, t| now - *t < DGA_REALERT_SECS);
    }
}

impl Default for DgaDetector {
    fn default() -> Self { Self::new() }
}

// ── Tests ──────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etld1_extraction() {
        assert_eq!(etld1("www.example.com"), "example.com");
        assert_eq!(etld1("example.com"), "example.com");
        assert_eq!(etld1("a.b.c.example.com"), "example.com");
        assert_eq!(etld1("foo.example.co.uk"), "example.co.uk");
        assert_eq!(etld1("example.co.uk"), "example.co.uk");
        assert_eq!(etld1("localhost"), "localhost");
        assert_eq!(etld1("a.b.example.com."), "example.com"); // trailing dot (FQDN)
    }

    #[test]
    fn subdomain_extraction() {
        assert_eq!(subdomain_part("www.example.com", "example.com"), "www");
        assert_eq!(subdomain_part("a.b.example.com", "example.com"), "a.b");
        assert_eq!(subdomain_part("example.com", "example.com"), "");
    }

    #[test]
    fn entropy_known_values() {
        assert_eq!(shannon_entropy(""), 0.0);
        assert_eq!(shannon_entropy("aaaa"), 0.0); // single symbol -> zero entropy
        // "abcd" — 4 distinct symbols, uniform -> exactly 2 bits/char
        assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-9);
        // A real word has meaningfully lower entropy than a random-looking
        // base32-ish label of similar length.
        let word = "application";
        let random_ish = "k3f9zqx7mplaw2vbn8";
        assert!(shannon_entropy(random_ish) > shannon_entropy(word));
    }

    #[test]
    fn benign_low_volume_pattern_never_flags() {
        let mut det = DnsExfilDetector::new();
        let mut last = None;
        for (i, sub) in ["www", "api", "cdn", "mail", "static"].iter().cycle().take(50).enumerate() {
            last = det.observe(&format!("{sub}.example.com"), i as f64);
        }
        assert!(last.is_none());
    }

    #[test]
    fn safe_domain_never_flags_even_with_many_unique_subdomains() {
        let mut det = DnsExfilDetector::new();
        let mut last = None;
        for i in 0..60 {
            let label: String = (0..35).map(|j| char::from(b'a' + ((i * 7 + j) % 26) as u8)).collect();
            last = det.observe(&format!("{label}.cloudfront.net"), i as f64);
        }
        assert!(last.is_none(), "cloudfront.net is allowlisted, should never flag");
    }

    #[test]
    fn synthetic_tunneling_burst_flags() {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let mut det = DnsExfilDetector::new();
        let mut flagged = None;
        // 40 queries, each a distinct long high-entropy (genuinely random
        // base-36) label under one attacker domain — the canonical
        // DNS-tunneling shape.
        for i in 0..40u32 {
            let label: String = (0..32)
                .map(|_| std::char::from_digit(rng.gen_range(0..36), 36).unwrap_or('a'))
                .collect();
            let host = format!("{label}.evil-tunnel.example");
            if let Some(detail) = det.observe(&host, i as f64) {
                flagged = Some(detail);
                break;
            }
        }
        assert!(flagged.is_some(), "a sustained high-entropy unique-subdomain burst should flag");
        let detail = flagged.unwrap();
        assert!(detail.contains("evil-tunnel.example"));
    }

    #[test]
    fn generated_labels_vs_real_names() {
        for l in ["kfjdhsuwqpoxz", "xjgnapnnbyrqbq", "lqwnbnlgmfvjfp", "a8f3k2m9x7q1", "cqlxvkhyofqtsfvqwsgxugwsjqmcvs"] {
            assert!(looks_generated(l), "{l} should look generated");
        }
        // (A few real names do trip it, e.g. "stackoverflow" — per-label errors
        // are absorbed by the burst rule's 60 %-of-8-distinct requirement.)
        for l in ["googlesyndication", "scorecardresearch", "doubleclick", "microsoftonline",
                  "facebook", "instagram", "wikipedia", "the-guardian", "xn--80ak6aa92e"] {
            assert!(!looks_generated(l), "{l} should look human-made");
        }
        assert!(!looks_generated("qzxkv"), "short labels are never judged");
    }

    #[test]
    fn looks_generated_rates_hold() {
        // Random labels are flagged at a high rate; a burst of 8 then trips the
        // 60 % rule with high probability. Seeded for a stable result.
        use rand::{Rng, SeedableRng};
        let mut rng = rand::rngs::StdRng::seed_from_u64(7);
        let n = 2000;
        let hits = (0..n).filter(|i| {
            let len = 8 + (i % 9);
            let s: String = (0..len).map(|_| (b'a' + rng.gen_range(0..26u8)) as char).collect();
            looks_generated(&s)
        }).count();
        assert!(hits * 100 / n >= 70, "random recall {}%", hits * 100 / n);
    }

    fn dga_burst(det: &mut DgaDetector, key: u32, names: &[&str], t0: f64) -> Option<DgaFinding> {
        let mut out = None;
        for (i, n) in names.iter().enumerate() {
            if let Some(f) = det.observe_failure(key, n, t0 + i as f64) { out = Some(f); }
        }
        out
    }

    const DGA: [&str; 10] = [
        "kfjdhsuwqpoxz.com", "xjgnapnnbyrqbq.net", "lqwnbnlgmfvjfp.org", "qfbqoaxnmxdlh.info",
        "bkuxlrdtmpzq.biz", "wdkqhfuxkcv.com", "jyxmgsdbpnw.net", "rskbzbwjtx.ru",
        "nvgmuyrcbdm.com", "yxnrkfpqto.cc",
    ];

    #[test]
    fn dga_stream_alerts_once_then_rate_limits() {
        let mut det = DgaDetector::new();
        let f = dga_burst(&mut det, 42, &DGA, 1000.0).expect("burst of generated NXDOMAINs");
        assert!(f.failed >= DGA_MIN_DISTINCT && f.generated * 10 >= f.failed * 6);
        assert!(!f.samples.is_empty() && f.samples.len() <= 4);
        // More of the same within 10 minutes: quiet.
        assert!(dga_burst(&mut det, 42, &DGA, 1100.0).is_none());
        // After the hold it can fire again.
        assert!(dga_burst(&mut det, 42, &DGA, 1000.0 + DGA_REALERT_SECS + 200.0).is_some());
    }

    #[test]
    fn typo_and_blocked_tracker_failures_do_not_alert() {
        let mut det = DgaDetector::new();
        let human = [
            "gogle.com", "facebok.com", "wikipeda.org", "amazn.com", "googlesyndication.com",
            "scorecardresearch.com", "taboola.com", "outbrain.com", "criteo.com", "adsrvr.org",
            "moatads.com", "pubmatic.com",
        ];
        assert!(dga_burst(&mut det, 7, &human, 0.0).is_none());
    }

    #[test]
    fn repeated_failures_of_one_name_and_local_zones_do_not_alert() {
        let mut det = DgaDetector::new();
        let same = ["corp-fileserver.example.com"; 30];
        assert!(dga_burst(&mut det, 8, &same, 0.0).is_none(), "split-horizon name failing off-VPN");
        let local = ["kfjdhsuwqpoxz.local", "xjgnapnnbyrq", "1.2.3.4.in-addr.arpa", "qfbqoaxnmxdlh.lan",
                     "bkuxlrdtmpzq.internal", "wdkqhfuxkcv.home", "jyxmgsdbpnw.localdomain", "rskbzbwjtx.corp"];
        assert!(dga_burst(&mut det, 9, &local, 0.0).is_none());
    }

    #[test]
    fn dga_is_per_process_and_windowed() {
        let mut det = DgaDetector::new();
        // Half the burst from each of two processes: neither crosses alone.
        assert!(dga_burst(&mut det, 1, &DGA[..5], 0.0).is_none());
        assert!(dga_burst(&mut det, 2, &DGA[5..], 0.0).is_none());
        // Spread beyond the window: never 8 at once.
        let mut slow = DgaDetector::new();
        for (i, n) in DGA.iter().enumerate() {
            assert!(slow.observe_failure(3, n, i as f64 * (DGA_WINDOW_SECS / 4.0)).is_none());
        }
        slow.prune(10_000.0);
        assert!(slow.per_key.is_empty() && slow.last_alert.is_empty());
    }

    #[test]
    fn window_expiry_resets_aggregate() {
        let mut det = DnsExfilDetector::new();
        // A small burst that alone doesn't cross thresholds...
        for i in 0..5u32 {
            det.observe(&format!("label{i}deadbeefcafefeed01234567.example.org"), i as f64);
        }
        // ...followed by a huge gap (window rolls over) then a few more —
        // should NOT accumulate across the gap into a false flag from just
        // a handful of post-gap queries.
        let result = det.observe("labelX.example.org", 100_000.0);
        assert!(result.is_none());
    }

    #[test]
    fn safe_cdn_domains_match_exactly() {
        assert!(is_safe_domain("akamaiedge.net") && is_safe_domain("cloudfront.net"));
        assert!(!is_safe_domain("evil-akamai.xyz"), "a lookalike is not the CDN");
        assert!(!is_safe_domain("microsoft.com.evil.io"));
    }
}
