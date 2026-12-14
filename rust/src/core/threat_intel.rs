//! Offline threat intelligence — blocklist loading and IP matching.
//!
//! Loads .txt, .csv, .list, .netset files from data/blocklists/.
//! One IP or CIDR per line, blank lines and # / ; comments ignored.
//! CSV format (Spamhaus DROP) supported: first column is the CIDR.
//! No network calls.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ipnet::IpNet;

use crate::utils::net::normalize_ip;

/// File extensions scanned for blocklist entries.
const EXTENSIONS: &[&str] = &[".txt", ".csv", ".list", ".netset"];

/// Minimum seconds between automatic reloads.
const RELOAD_COOLDOWN_SECS: f64 = 30.0;

// ── Per-file index (for match_source lookups) ──────────────────────

struct FileIndex {
    bare_ips:  HashSet<String>,
    networks:  Vec<IpNet>,
    /// Parsed from `# category: xxx` header comment in the file.
    #[allow(dead_code)]
    category:  Option<String>,
}

// ── ThreatIntel ────────────────────────────────────────────────────

pub struct ThreatIntel {
    dir:             PathBuf,
    networks:        Vec<IpNet>,
    bare_ips:        HashSet<String>,
    source_counts:   HashMap<String, usize>,
    per_file:        HashMap<String, FileIndex>,
    last_load:       Option<Instant>,
    total_entries:   usize,
    /// Maps lowercase filename → category string (from `# category: xxx` header)
    file_categories: HashMap<String, String>,
    /// Malicious autonomous-system numbers (Spamhaus ASN-DROP + variants).
    /// Loaded from any blocklist file whose name contains `asndrop`.
    asn_drop:        HashSet<u32>,
    /// Addresses the ipsum feed lists on fewer than `IPSUM_MIN_LISTS` source
    /// lists (address → how many). Not a threat-list hit: a fact about the
    /// address, with its low confidence stated.
    weak:            HashMap<String, u8>,
}

impl ThreatIntel {
    pub fn new(blocklist_dir: &Path) -> Self {
        let mut ti = Self {
            dir:             blocklist_dir.to_path_buf(),
            networks:        Vec::new(),
            bare_ips:        HashSet::new(),
            source_counts:   HashMap::new(),
            per_file:        HashMap::new(),
            last_load:       None,
            total_entries:   0,
            file_categories: HashMap::new(),
            asn_drop:        HashSet::new(),
            weak:            HashMap::new(),
        };
        ti.load();
        ti
    }

    // ── Public API ─────────────────────────────────────────────────

    /// True if the IP matches any loaded blocklist entry.
    pub fn is_threat(&self, ip_str: &str) -> bool {
        let norm = normalize_ip(ip_str);
        if self.bare_ips.contains(&norm) {
            return true;
        }
        let addr: IpAddr = match norm.parse() {
            Ok(a) => a,
            Err(_) => return false,
        };
        self.networks.iter().any(|net| net.contains(&addr))
    }

    /// How many source lists the ipsum feed has `ip_str` on, when that is too
    /// few to call it a threat (1 or 2) and no other list has it either.
    pub fn weak_listing(&self, ip_str: &str) -> Option<u8> {
        if self.weak.is_empty() { return None; }
        let n = *self.weak.get(&normalize_ip(ip_str))?;
        (!self.is_threat(ip_str)).then_some(n)
    }

    /// Every blocklist file containing `ip_str`, sorted by name (deterministic).
    pub fn matching_sources(&self, ip_str: &str) -> Vec<String> {
        let norm = normalize_ip(ip_str);
        let addr: IpAddr = match norm.parse() { Ok(a) => a, Err(_) => return Vec::new() };
        let mut v: Vec<String> = self.per_file.iter()
            .filter(|(_, idx)| idx.bare_ips.contains(&norm)
                || idx.networks.iter().any(|net| net.contains(&addr)))
            .map(|(f, _)| f.clone())
            .collect();
        v.sort();
        v
    }

    /// Return the blocklist filename that matched, or None. A non-Tor list is
    /// preferred when the IP appears on several (previously this returned
    /// whichever file the HashMap iterated first — random per run).
    pub fn match_source(&self, ip_str: &str) -> Option<String> {
        let srcs = self.matching_sources(ip_str);
        srcs.iter().find(|f| !self.file_is_tor(f)).or(srcs.first()).cloned()
    }

    fn file_is_tor(&self, fname: &str) -> bool {
        fname.to_lowercase().contains("tor")
            || self.file_categories.get(fname).map_or(false, |c| c.to_lowercase().contains("tor"))
    }

    /// True if `ip_str` appears ONLY on Tor-exit lists. An IP that is also on
    /// a malicious list must not get the Tor browser leniency.
    pub fn is_only_tor_exit(&self, ip_str: &str) -> bool {
        let srcs = self.matching_sources(ip_str);
        !srcs.is_empty() && srcs.iter().all(|f| self.file_is_tor(f))
    }

    pub fn total_entries(&self) -> usize { self.total_entries }
    pub fn list_count(&self) -> usize { self.source_counts.len() }
    pub fn asn_drop_count(&self) -> usize { self.asn_drop.len() }

    /// If `asn_str` (e.g. `"AS15169 Google LLC"` from a GeoIP lookup) names an
    /// autonomous system on the ASN-DROP list, return that AS number.
    pub fn asn_drop_hit(&self, asn_str: &str) -> Option<u32> {
        if self.asn_drop.is_empty() { return None; }
        let num = parse_as_number(asn_str)?;
        if self.asn_drop.contains(&num) { Some(num) } else { None }
    }

    /// Return the category of the blocklist file that matched `ip_str`, if any.
    /// Category is parsed from a `# category: xxx` header line near the top of the file.
    pub fn match_category(&self, ip_str: &str) -> Option<String> {
        let fname = self.match_source(ip_str)?;
        self.file_categories.get(&fname).cloned()
    }

    /// True if `ip_str` is in a file whose category is a TOR exit variant,
    /// OR whose filename contains "tor".
    pub fn is_tor_exit(&self, ip_str: &str) -> bool {
        if let Some(fname) = self.match_source(ip_str) {
            let fname_lower = fname.to_lowercase();
            if fname_lower.contains("tor") {
                return true;
            }
            if let Some(cat) = self.file_categories.get(&fname) {
                let cat_lower = cat.to_lowercase();
                if cat_lower.contains("tor") {
                    return true;
                }
            }
        }
        false
    }

    /// (Re)load all blocklist files. Respects cooldown.
    pub fn load(&mut self) -> (usize, usize) {
        if let Some(last) = self.last_load {
            if last.elapsed().as_secs_f64() < RELOAD_COOLDOWN_SECS {
                return (self.source_counts.len(), self.total_entries);
            }
        }
        self.last_load = Some(Instant::now());

        let mut networks: Vec<IpNet> = Vec::new();
        let mut bare: HashSet<String> = HashSet::new();
        let mut counts: HashMap<String, usize> = HashMap::new();
        let mut per_file: HashMap<String, FileIndex> = HashMap::new();
        let mut categories: HashMap<String, String> = HashMap::new();
        let mut asn_drop: HashSet<u32> = HashSet::new();
        let mut weak: HashMap<String, u8> = HashMap::new();

        if !self.dir.is_dir() {
            self.weak = HashMap::new();
            let _ = fs::create_dir_all(&self.dir);
            self.networks = networks;
            self.bare_ips = bare;
            self.source_counts = counts;
            self.per_file = per_file;
            self.total_entries = 0;
            self.asn_drop = asn_drop;
            return (0, 0);
        }

        let mut entries: Vec<_> = match fs::read_dir(&self.dir) {
            Ok(rd) => rd.filter_map(|e| e.ok()).collect(),
            Err(_) => Vec::new(),
        };
        entries.sort_by_key(|e| e.file_name());

        for entry in entries {
            let fname = entry.file_name().to_string_lossy().to_string();
            let fpath = entry.path();
            if !fpath.is_file() {
                continue;
            }

            // ASN-DROP files (Spamhaus `asndrop.json` / `.txt`) list autonomous
            // system numbers, not IPs — parse them separately (any extension).
            if fname.to_lowercase().contains("asndrop") {
                if let Ok(content) = fs::read_to_string(&fpath) {
                    let mut n = 0usize;
                    for line in content.lines() {
                        if let Some(num) = parse_asndrop_line(line) {
                            asn_drop.insert(num);
                            n += 1;
                        }
                    }
                    if n > 0 { counts.insert(fname.clone(), n); }
                }
                continue;
            }

            let ext = Path::new(&fname)
                .extension()
                .map(|e| format!(".{}", e.to_string_lossy().to_lowercase()))
                .unwrap_or_default();
            if !EXTENSIONS.contains(&ext.as_str()) {
                continue;
            }

            let mut file_ips: HashSet<String> = HashSet::new();
            let mut file_nets: Vec<IpNet> = Vec::new();
            let mut n = 0usize;
            let mut file_category: Option<String> = None;

            let content = match fs::read_to_string(&fpath) {
                Ok(c) => c,
                Err(_) => continue,
            };

            // Scan first 20 lines for `# category: xxx` header
            for raw_line in content.lines().take(20) {
                let trimmed = raw_line.trim();
                if trimmed.starts_with('#') {
                    let body = trimmed[1..].trim().to_lowercase();
                    if let Some(rest) = body.strip_prefix("category:") {
                        let cat = rest.trim().to_string();
                        if !cat.is_empty() {
                            file_category = Some(cat);
                            break;
                        }
                    }
                } else if !trimmed.is_empty() {
                    // First non-comment, non-blank line: stop header scan
                    break;
                }
            }

            // ipsum gives each address the number of source lists it is on,
            // and its own instructions keep only "at least 3" for blocking.
            // One or two lists is a weak signal: kept as a fact, not a FOE.
            let ipsum = fname.to_lowercase().contains("ipsum");
            for raw_line in content.lines() {
                if let Some(parsed) = parse_line(raw_line) {
                    if ipsum && !parsed.contains('/') {
                        if let Some(lists) = ipsum_count(raw_line).filter(|&c| c < IPSUM_MIN_LISTS) {
                            weak.insert(normalize_ip(&parsed), lists);
                            continue;
                        }
                    }
                    n += 1;
                    if parsed.contains('/') {
                        if let Ok(net) = parsed.parse::<IpNet>() {
                            networks.push(net);
                            file_nets.push(net);
                        }
                    } else {
                        let norm = normalize_ip(&parsed);
                        bare.insert(norm.clone());
                        file_ips.insert(norm);
                    }
                }
            }

            if n > 0 {
                counts.insert(fname.clone(), n);
                let cat_clone = file_category.clone();
                if let Some(cat) = file_category {
                    categories.insert(fname.clone(), cat);
                }
                per_file.insert(fname, FileIndex {
                    bare_ips: file_ips,
                    networks: file_nets,
                    category: cat_clone,
                });
            }
        }

        let total = counts.values().sum();
        self.networks = networks;
        self.bare_ips = bare;
        self.source_counts = counts;
        self.file_categories = categories;
        self.per_file = per_file;
        self.total_entries = total;
        self.asn_drop = asn_drop;
        self.weak = weak;
        (self.source_counts.len(), total)
    }

    /// Force a reload, ignoring cooldown.
    #[allow(dead_code)] // public API — invoked after an out-of-band blocklist refresh
    pub fn force_reload(&mut self) -> (usize, usize) {
        self.last_load = None;
        self.load()
    }

    /// Age in days of the OLDEST blocklist file (the staleness bottleneck).
    /// Returns None when the directory has no readable blocklist files.
    pub fn oldest_file_age_days(&self) -> Option<f64> {
        let exts = ["txt", "csv", "list", "netset", "ipset"];
        let now = std::time::SystemTime::now();
        let mut oldest: Option<f64> = None;
        let rd = fs::read_dir(&self.dir).ok()?;
        for entry in rd.filter_map(|e| e.ok()) {
            let path = entry.path();
            let is_blocklist = path.extension()
                .and_then(|e| e.to_str())
                .map(|e| exts.contains(&e.to_lowercase().as_str()))
                .unwrap_or(false);
            if !is_blocklist { continue; }
            if let Ok(meta) = entry.metadata() {
                if let Ok(modified) = meta.modified() {
                    if let Ok(elapsed) = now.duration_since(modified) {
                        let days = elapsed.as_secs_f64() / 86_400.0;
                        oldest = Some(oldest.map_or(days, |o: f64| o.max(days)));
                    }
                }
            }
        }
        oldest
    }
}

// ── ASN parsing ────────────────────────────────────────────────────

/// Extract a leading autonomous-system number from a string such as
/// `"AS15169 Google LLC"`, `"as15169"`, or a bare `"15169 ..."`.
fn parse_as_number(s: &str) -> Option<u32> {
    let t = s.trim();
    let rest = t.strip_prefix("AS")
        .or_else(|| t.strip_prefix("as"))
        .unwrap_or(t);
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

/// Parse one ASN-DROP line — supports both the JSON-lines form
/// (`{"asn":64512,...}`) and the legacy text form (`AS64512 ; org, CC`).
/// Comment/blank lines return None.
fn parse_asndrop_line(raw: &str) -> Option<u32> {
    let line = raw.trim_start_matches('\u{FEFF}').trim();
    if line.is_empty() || line.starts_with(';') || line.starts_with('#') {
        return None;
    }
    if line.starts_with('{') {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
            if let Some(n) = v.get("asn").and_then(|a| a.as_u64()) {
                return Some(n as u32);
            }
            return None; // JSON metadata/header line without an asn field
        }
    }
    parse_as_number(line)
}

// ── Line parsing ───────────────────────────────────────────────────

/// ipsum lists an address as a threat from this many source lists up (the
/// feed's own "at least 3 (black)lists" for a ready-to-use ban list).
const IPSUM_MIN_LISTS: u8 = 3;

/// The count column of an ipsum line ("1.2.3.4<TAB>7" → 7): how many source
/// lists the address is on. None for a comment or a line without one.
fn ipsum_count(raw: &str) -> Option<u8> {
    let line = raw.trim_start_matches('\u{FEFF}').trim();
    if line.is_empty() || line.starts_with('#') { return None; }
    let mut cols = line.split_whitespace();
    let (_ip, count) = (cols.next()?, cols.next()?);
    if cols.next().is_some() { return None; }
    count.parse::<u32>().ok().map(|c| c.min(255) as u8)
}

fn parse_line(raw: &str) -> Option<String> {
    // A UTF-8 BOM (PowerShell 5 `Set-Content -Encoding UTF8` writes one)
    // would otherwise corrupt the first entry of every downloaded list.
    let line = raw.trim_start_matches('\u{FEFF}').trim();
    if line.is_empty() {
        return None;
    }
    let first = line.as_bytes()[0];
    if first == b'#' || first == b';' {
        return None;
    }
    // Strip inline comments
    let mut s = line;
    for sep in &['#', ';'] {
        if let Some(idx) = s.find(*sep) {
            if idx > 0 {
                s = s[..idx].trim();
            }
        }
    }
    // Handle CSV: take first comma-delimited field
    if let Some(idx) = s.find(',') {
        s = s[..idx].trim();
    }
    // Whitespace-separated extra columns (ipsum: "1.2.3.4\t7", Spamhaus DROP
    // after the ';' strip): keep the first token only. Previously the whole
    // "1.2.3.4\t7" was stored, so the largest feed never matched anything
    // while still counting toward the loaded-entry total.
    let s = s.split_whitespace().next().unwrap_or("");
    if s.is_empty() {
        return None;
    }
    // Only accept real addresses / networks so junk lines don't inflate counts.
    if s.contains('/') {
        s.parse::<IpNet>().ok()?;
    } else {
        normalize_ip(s).parse::<IpAddr>().ok()?;
    }
    Some(s.to_string())
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipsum_addresses_on_one_or_two_lists_are_a_fact_not_a_threat() {
        assert_eq!(ipsum_count("1.2.3.4\t7"), Some(7));
        assert_eq!(ipsum_count("\u{FEFF}1.2.3.4\t1"), Some(1));
        assert_eq!(ipsum_count("# IPsum Threat Intelligence Feed"), None);
        assert_eq!(ipsum_count("1.2.3.4"), None);
        let dir = std::env::temp_dir().join(format!("ts_ipsum_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ipsum.txt"), "# header\n203.0.113.9\t5\n203.0.113.10\t3\n203.0.113.11\t2\n203.0.113.12\t1\n").unwrap();
        // The same shape in another file is not ipsum: every line counts as before.
        fs::write(dir.join("other.txt"), "198.51.100.7\t1\n203.0.113.12\n").unwrap();
        let ti = ThreatIntel::new(&dir);
        assert!(ti.is_threat("203.0.113.9") && ti.is_threat("203.0.113.10"), "three or more lists: a threat");
        assert!(!ti.is_threat("203.0.113.11"), "two lists: not a threat-list hit");
        assert_eq!(ti.weak_listing("203.0.113.11"), Some(2));
        assert!(ti.is_threat("198.51.100.7"), "only the ipsum file has a count column");
        // Another list has it outright: that wins, and it is not "weak".
        assert!(ti.is_threat("203.0.113.12"));
        assert_eq!(ti.weak_listing("203.0.113.12"), None);
        assert_eq!(ti.weak_listing("8.8.8.8"), None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_line_handles_ipsum_bom_and_comments() {
        assert_eq!(parse_line("1.2.3.4\t7").as_deref(), Some("1.2.3.4"));
        assert_eq!(parse_line("\u{FEFF}5.6.7.8").as_deref(), Some("5.6.7.8"));
        assert_eq!(parse_line("10.0.0.0/8 ; SBL123").as_deref(), Some("10.0.0.0/8"));
        assert_eq!(parse_line("9.9.9.9,foo,bar").as_deref(), Some("9.9.9.9"));
        assert_eq!(parse_line("# comment"), None);
        assert_eq!(parse_line("not-an-ip"), None);
        assert_eq!(parse_line("2001:db8::1 3").as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn parses_as_number_forms() {
        assert_eq!(parse_as_number("AS15169 Google LLC"), Some(15169));
        assert_eq!(parse_as_number("as64512"), Some(64512));
        assert_eq!(parse_as_number("64512 ; org, US"), Some(64512));
        assert_eq!(parse_as_number("Google LLC"), None);
        assert_eq!(parse_as_number(""), None);
    }

    #[test]
    fn parses_asndrop_lines() {
        // JSON-lines form (current Spamhaus asndrop.json).
        assert_eq!(
            parse_asndrop_line(r#"{"asn":64512,"cc":"US","asname":"EXAMPLE"}"#),
            Some(64512),
        );
        // Legacy text form.
        assert_eq!(parse_asndrop_line("AS64512 ; Example, US"), Some(64512));
        // Comments / metadata / blanks are skipped.
        assert_eq!(parse_asndrop_line("; comment"), None);
        assert_eq!(parse_asndrop_line(r#"{"type":"metadata","version":1}"#), None);
        assert_eq!(parse_asndrop_line(""), None);
    }
}
