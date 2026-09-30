//! Offline IOC (Indicator of Compromise) store.
//!
//! Ingests threat-intel indicator files from `data/iocs/` and indexes the
//! indicator types ThreatIntel does NOT already cover: **binary SHA-256 hashes**,
//! **domains**, **AS numbers**, and **JA3** TLS fingerprints (the last reserved
//! for the future JA3 feature). IPs/CIDRs remain `threat_intel.rs`'s job.
//!
//! Parsing is format-agnostic by design: every file is tokenised on a broad set
//! of delimiters and each token is classified by shape. This transparently
//! handles STIX 2.x indicator patterns (`[file:hashes.'SHA-256' = '…']`,
//! `[domain-name:value = '…']`), MISP CSV exports, and plain one-per-line lists —
//! without a bespoke parser per format. A strict domain validator keeps STIX
//! structural tokens (`file:hashes.`) and IP literals out of the domain set.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

const README: &str = "\
ThoughtSlayer IOC feeds
=======================
Drop offline threat-intel indicator files in this folder (data/iocs/). Any text
format works — they are tokenised and classified by shape:
  * 64-hex tokens        -> file SHA-256 hashes (matched against process binaries)
  * tokens like AS64512  -> autonomous-system numbers
  * domain.tld tokens    -> domains (subdomains of a listed domain also match)
  * 32-hex tokens        -> JA3 fingerprints (only in files whose name contains 'ja3')
Supported sources: STIX 2.x bundles (.json), MISP CSV exports, plain lists.
Lines starting with # or ; are ignored. IPs/CIDRs belong in data/blocklists/.
";

pub struct IocStore {
    dir:        PathBuf,
    sha256:     HashSet<String>,
    domains:    HashSet<String>,
    asns:       HashSet<u32>,
    ja3:        HashSet<String>,
    file_count: usize,
}

impl IocStore {
    pub fn new(dir: &Path) -> Self {
        let mut s = Self {
            dir:        dir.to_path_buf(),
            sha256:     HashSet::new(),
            domains:    HashSet::new(),
            asns:       HashSet::new(),
            ja3:        HashSet::new(),
            file_count: 0,
        };
        s.load();
        s
    }

    pub fn load(&mut self) {
        self.sha256.clear();
        self.domains.clear();
        self.asns.clear();
        self.ja3.clear();
        self.file_count = 0;

        let entries = match fs::read_dir(&self.dir) {
            Ok(e) => e,
            Err(_) => {
                // No IOC dir yet — create it with a format README and stop.
                let _ = fs::create_dir_all(&self.dir);
                let readme = self.dir.join("iocs_README.txt");
                if !readme.is_file() {
                    let _ = fs::write(&readme, README);
                }
                return;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_lowercase();
            if name.ends_with("readme.txt") || name.starts_with("iocs_readme") {
                continue;
            }
            let text = match fs::read_to_string(&path) {
                Ok(t) => t,
                Err(_) => continue,
            };
            let ja3_file = name.contains("ja3");
            self.ingest_text(&text, ja3_file);
            self.file_count += 1;
        }
    }

    // ── Lookups ────────────────────────────────────────────────────

    /// True if `hex` (a lowercase/uppercase SHA-256) is a known-bad binary hash.
    pub fn hash_hit(&self, hex: &str) -> bool {
        !hex.is_empty() && self.sha256.contains(&hex.to_lowercase())
    }

    /// True if `domain` (or any parent domain of it) is a listed IOC domain.
    pub fn domain_hit(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_lowercase();
        if d.is_empty() {
            return false;
        }
        let mut rest = d.as_str();
        loop {
            if self.domains.contains(rest) {
                return true;
            }
            match rest.find('.') {
                Some(pos) => rest = &rest[pos + 1..],
                None => return false,
            }
        }
    }

    /// If the GeoIP ASN string (e.g. "AS64512 Evil LLC") names a listed AS,
    /// return its number.
    pub fn asn_hit(&self, asn_str: &str) -> Option<u32> {
        let n = parse_as_number(asn_str)?;
        if self.asns.contains(&n) { Some(n) } else { None }
    }

    /// True if the JA3 fingerprint is listed (reserved for the JA3 feature).
    pub fn ja3_hit(&self, ja3: &str) -> bool {
        !ja3.is_empty() && self.ja3.contains(&ja3.to_lowercase())
    }

    /// (hashes, domains, asns, ja3) counts.
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        (self.sha256.len(), self.domains.len(), self.asns.len(), self.ja3.len())
    }

    /// Number of loaded SHA-256 IOCs (hashing binaries is only worth it then).
    pub fn hash_count(&self) -> usize { self.sha256.len() }

    pub fn total(&self) -> usize {
        self.sha256.len() + self.domains.len() + self.asns.len() + self.ja3.len()
    }

    pub fn file_count(&self) -> usize {
        self.file_count
    }

    // ── Parsing ────────────────────────────────────────────────────

    fn ingest_text(&mut self, text: &str, ja3_file: bool) {
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            for tok in line.split(|c: char| {
                c.is_whitespace()
                    || matches!(c, ',' | '"' | '\'' | '[' | ']' | '{' | '}'
                                | '(' | ')' | ';' | '=' | '\\' | '<' | '>')
            }) {
                let t = tok.trim();
                if t.is_empty() {
                    continue;
                }
                self.classify_token(t, ja3_file);
            }
        }
    }

    fn classify_token(&mut self, t: &str, ja3_file: bool) {
        // AS numbers must be explicitly prefixed (avoid treating bare ports/ints as ASNs).
        if t.len() >= 3 && (t.starts_with("AS") || t.starts_with("as")) {
            if let Some(n) = parse_as_number(t) {
                self.asns.insert(n);
                return;
            }
        }
        let lower = t.to_lowercase();
        if is_hex(&lower, 64) {
            self.sha256.insert(lower);
            return;
        }
        if ja3_file && is_hex(&lower, 32) {
            self.ja3.insert(lower);
            return;
        }
        if looks_like_domain(&lower) {
            self.domains.insert(lower);
        }
    }
}

// ── Free helpers ───────────────────────────────────────────────────

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn parse_as_number(s: &str) -> Option<u32> {
    let t = s.trim();
    let t = t.strip_prefix("AS").or_else(|| t.strip_prefix("as")).unwrap_or(t);
    let digits: String = t.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Strict domain shape check — rejects IP literals (numeric TLD), STIX structural
/// tokens (colons/slashes), and malformed labels, so only real domains land in
/// the domain set.
fn looks_like_domain(t: &str) -> bool {
    let t = t.trim_end_matches('.');
    if t.is_empty() || t.len() > 253 || !t.contains('.') {
        return false;
    }
    for label in t.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    // TLD must be alphabetic (this rejects IPv4 literals like 1.2.3.4).
    let tld = t.rsplit('.').next().unwrap_or("");
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const HASH_A: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    fn store(tag: &str, files: &[(&str, &str)]) -> IocStore {
        let dir = std::env::temp_dir().join(format!("ts_ioc_{tag}"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::create_dir_all(&dir);
        for (name, content) in files {
            fs::write(dir.join(name), content).unwrap();
        }
        IocStore::new(&dir)
    }

    #[test]
    fn plain_lists_index_hashes_domains_asns() {
        let s = store("plain", &[
            ("hashes.txt", &format!("# malware hashes\n{HASH_A}\n")),
            ("domains.txt", "evil.com\nbad.example.net\n"),
            ("asns.txt", "AS64512\nAS13335\n"),
        ]);
        assert!(s.hash_hit(HASH_A));
        assert!(s.hash_hit(&HASH_A.to_uppercase()), "case-insensitive");
        assert!(s.domain_hit("evil.com"));
        assert_eq!(s.asn_hit("AS64512 Evil LLC"), Some(64512));
        assert!(s.asn_hit("AS15169 Google").is_none());
    }

    #[test]
    fn domain_matching_covers_subdomains_only() {
        let s = store("dom", &[("d.txt", "evil.com\n")]);
        assert!(s.domain_hit("evil.com"));
        assert!(s.domain_hit("c2.evil.com"), "subdomain matches");
        assert!(s.domain_hit("a.b.evil.com."), "trailing dot + deep subdomain");
        assert!(!s.domain_hit("notevil.com"), "sibling must NOT match");
        assert!(!s.domain_hit("evil.com.attacker.net"), "suffix trick must not match");
    }

    #[test]
    fn stix_pattern_text_is_parsed_by_tokeniser() {
        let stix = format!(
            r#"{{ "type":"bundle","objects":[
                {{ "type":"indicator","pattern":"[file:hashes.'SHA-256' = '{HASH_A}']" }},
                {{ "type":"indicator","pattern":"[domain-name:value = 'c2.example.org']" }} ]}}"#);
        let s = store("stix", &[("feed.json", &stix)]);
        assert!(s.hash_hit(HASH_A), "SHA-256 extracted from STIX pattern");
        assert!(s.domain_hit("c2.example.org"), "domain extracted from STIX pattern");
        // STIX structural token must NOT become a domain.
        assert!(!s.domain_hit("file:hashes"));
    }

    #[test]
    fn ip_literals_are_not_domains() {
        let s = store("ip", &[("mixed.txt", "1.2.3.4\n8.8.8.8\nevil.com\n")]);
        assert!(!s.domain_hit("1.2.3.4"), "IPv4 literal is not a domain");
        let (_, domains, _, _) = s.counts();
        assert_eq!(domains, 1, "only evil.com indexed, not the IPs");
    }

    #[test]
    fn ja3_only_from_ja3_named_files() {
        let ja3 = "e7d705a3286e19ea42f587b344ee6865"; // 32 hex
        let s1 = store("ja3yes", &[("ja3_fingerprints.txt", ja3)]);
        assert!(s1.ja3_hit(ja3));
        let s2 = store("ja3no", &[("random.txt", ja3)]);
        assert!(!s2.ja3_hit(ja3), "32-hex in a non-ja3 file is ignored");
    }

    #[test]
    fn missing_dir_yields_empty_store_and_readme() {
        let dir = std::env::temp_dir().join("ts_ioc_missing_unique");
        let _ = fs::remove_dir_all(&dir);
        let s = IocStore::new(&dir);
        assert_eq!(s.total(), 0);
        assert!(dir.join("iocs_README.txt").is_file(), "README dropped for the user");
    }

    #[test]
    fn domain_validator_rejects_junk() {
        assert!(looks_like_domain("evil.com"));
        assert!(looks_like_domain("a.b.co.uk"));
        assert!(!looks_like_domain("file:hashes."));
        assert!(!looks_like_domain("1.2.3.4"));
        assert!(!looks_like_domain("noTLD"));
        assert!(!looks_like_domain("-bad.com"));
    }
}
