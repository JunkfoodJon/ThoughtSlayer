//! Canary DNS names — deception by name (DETECTION_BATCH1 #4, T1552).
//!
//! Extends the honeyport idea from ports to *hostnames*: a few fake internal
//! names, unique to this install, planted where an intruder looking for
//! credentials would read them (a saved RDP connection, a server list, an old
//! credentials note). Nothing legitimate ever resolves them, and DNS-Client
//! ETW reports every lookup with its process — so **any resolution of a
//! canary** names the exact process that read the decoys and acted on them.
//!
//! Fully offline: the names live under `.internal` (reserved for private use,
//! never delegated on the public internet), so a forwarded query leaks
//! nothing and simply fails — the failure is the tripwire.
//!
//! Writing files into the user's folders is a posture change, so the decoy
//! files are opt-in (`canary_files` in `deception_config.json`, default off).
//! Only files this module wrote are ever removed, and only while their content
//! is still exactly what was written; a user's file of the same name is never
//! overwritten.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use rand::Rng;
use serde::{Deserialize, Serialize};

/// Reserved private-use TLD (ICANN, 2024) — never resolvable publicly.
pub const CANARY_TLD: &str = "internal";
const REALERT_SECS: f64 = 600.0;
const LIMITER_CAP: usize = 1024;

const LOWER_ALNUM: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";

fn rand_token(rng: &mut impl Rng, n: usize) -> String {
    (0..n).map(|_| LOWER_ALNUM[rng.gen_range(0..LOWER_ALNUM.len())] as char).collect()
}

/// Three plausible, unguessable internal hostnames sharing one fake company
/// zone, e.g. `vpn-k3x9qa.corp-7m2p.internal`.
pub fn generate_names(rng: &mut impl Rng) -> Vec<String> {
    let zone = format!("corp-{}.{}", rand_token(rng, 4), CANARY_TLD);
    ["vpn", "backup", "files"].iter()
        .map(|svc| format!("{}-{}.{}", svc, rand_token(rng, 6), zone))
        .collect()
}

/// Every label is 1–63 chars of [a-z0-9-], not starting/ending with '-', and
/// the name ends in the reserved TLD.
pub fn is_valid_canary(name: &str) -> bool {
    name.ends_with(&format!(".{}", CANARY_TLD))
        && name.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

/// The canary `query` refers to, if any: the name itself, a subdomain of it,
/// or the name with a DNS search suffix appended (Windows may try
/// `name.<primary suffix>` after the bare name fails).
pub fn matching_canary<'a>(query: &str, names: &'a [String]) -> Option<&'a String> {
    let q = query.trim().trim_end_matches('.').to_ascii_lowercase();
    if q.is_empty() { return None; }
    names.iter().find(|n| {
        let n = n.as_str();
        // Cheap containment test first — this runs on every DNS event.
        q.contains(n) && (q == n || q.ends_with(&format!(".{n}")) || q.starts_with(&format!("{n}.")))
    })
}

/// One alert per (process, canary) per `REALERT_SECS`.
#[derive(Default)]
pub struct CanaryLimiter {
    last: HashMap<(u32, String), f64>,
}

impl CanaryLimiter {
    pub fn should_alert(&mut self, pid: u32, name: &str, now: f64) -> bool {
        let key = (pid, name.to_string());
        if self.last.get(&key).map_or(false, |&t| now - t < REALERT_SECS) { return false; }
        if self.last.len() >= LIMITER_CAP {
            self.last.retain(|_, t| now - *t < REALERT_SECS);
            if self.last.len() >= LIMITER_CAP { self.last.clear(); }
        }
        self.last.insert(key, now);
        true
    }
}

// ── Decoy files ─────────────────────────────────────────────────────

/// A decoy this module wrote: where, and a fingerprint of exactly what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlantedFile {
    pub path: String,
    pub len:  u64,
    pub fnv:  String,
}

/// FNV-1a 64 as hex — only used to recognise our own unmodified content.
fn fnv1a(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= *b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{h:016x}")
}

/// `%USERPROFILE%\Documents\IT`, or None when there's no profile or the
/// folder resolves into OneDrive (the decoys would be uploaded — the tool
/// that watches for leaks must not cause one).
pub fn decoy_dir() -> Option<PathBuf> {
    let profile = std::env::var("USERPROFILE").ok().filter(|p| !p.trim().is_empty())?;
    let docs = Path::new(&profile).join("Documents");
    let real = fs::canonicalize(&docs).unwrap_or(docs.clone());
    if real.to_string_lossy().to_ascii_lowercase().contains("onedrive") { return None; }
    Some(docs.join("IT"))
}

/// The three decoy files for `names` (fake usernames, random throwaway
/// passwords — nothing real).
pub fn decoy_contents(names: &[String], rng: &mut impl Rng) -> Vec<(&'static str, String)> {
    let get = |i: usize| names.get(i).or(names.first()).cloned().unwrap_or_default();
    let (vpn, backup, files) = (get(0), get(1), get(2));
    let domain = vpn.split('.').nth(1).unwrap_or("corp").to_ascii_uppercase();
    let user = format!("j.{}", rand_token(rng, 5));
    vec![
        ("vpn-backup.rdp", format!(
            "screen mode id:i:2\r\nfull address:s:{vpn}\r\nusername:s:{domain}\\svc_backup\r\n\
             prompt for credentials:i:1\r\nauthentication level:i:2\r\n")),
        ("servers.txt", format!(
            "Infrastructure - internal hosts (old list, see IT wiki)\r\n\r\n\
             vpn      {vpn}\r\nbackup   {backup}\r\nfiles    {files}   \\\\{files}\\share\r\n")),
        ("credentials-old.txt", format!(
            "OLD - migrated, do not use\r\n\r\n\
             {vpn}      user: {user}        pass: {}\r\n\
             {backup}   user: svc_backup    pass: {}\r\n",
            rand_token(rng, 14), rand_token(rng, 14))),
    ]
}

/// Outcome of planting or removing decoys, for the user-facing log.
#[derive(Debug, Default)]
pub struct FileReport {
    pub written:  Vec<String>,
    pub removed:  Vec<String>,
    pub skipped:  Vec<String>, // a file of that name that isn't ours / was modified
    pub errors:   Vec<String>,
    pub dir_created: bool,
}

/// Write each decoy into `dir` unless a file of that name already exists.
/// A file we planted earlier that is still unmodified counts as present.
pub fn plant(dir: &Path, files: &[(&str, String)], already: &[PlantedFile]) -> (Vec<PlantedFile>, FileReport) {
    let mut rep = FileReport::default();
    let mut planted: Vec<PlantedFile> = Vec::new();
    if !dir.exists() {
        match fs::create_dir_all(dir) {
            Ok(()) => rep.dir_created = true,
            Err(e) => { rep.errors.push(format!("{}: {}", dir.display(), e)); return (planted, rep); }
        }
    }
    for (name, content) in files {
        let path = dir.join(name);
        let path_s = path.to_string_lossy().into_owned();
        if path.exists() {
            match already.iter().find(|p| p.path.eq_ignore_ascii_case(&path_s)) {
                Some(p) if is_unmodified(p) => { planted.push(p.clone()); }
                _ => rep.skipped.push(path_s), // the user's file (or one they edited) — leave it
            }
            continue;
        }
        match crate::utils::fsx::write_atomic(&path, content.as_bytes()) {
            Ok(()) => {
                planted.push(PlantedFile { path: path_s.clone(), len: content.len() as u64, fnv: fnv1a(content.as_bytes()) });
                rep.written.push(path_s);
            }
            Err(e) => rep.errors.push(format!("{}: {}", path_s, e)),
        }
    }
    (planted, rep)
}

fn is_unmodified(p: &PlantedFile) -> bool {
    match fs::read(&p.path) {
        Ok(bytes) => bytes.len() as u64 == p.len && fnv1a(&bytes) == p.fnv,
        Err(_) => false,
    }
}

/// Delete the decoys we wrote whose content is unchanged; keep anything the
/// user edited. Removes `dir` only if we created it and it is now empty.
/// Returns the records that remain on disk (modified ones) plus the report.
pub fn remove(planted: &[PlantedFile], dir: Option<&Path>, dir_created: bool) -> (Vec<PlantedFile>, FileReport) {
    let mut rep = FileReport::default();
    let mut kept = Vec::new();
    for p in planted {
        if !Path::new(&p.path).exists() { continue; }
        if !is_unmodified(p) {
            rep.skipped.push(p.path.clone());
            kept.push(p.clone());
            continue;
        }
        match fs::remove_file(&p.path) {
            Ok(()) => rep.removed.push(p.path.clone()),
            Err(e) => { rep.errors.push(format!("{}: {}", p.path, e)); kept.push(p.clone()); }
        }
    }
    if let (Some(d), true) = (dir, dir_created) {
        // remove_dir refuses a non-empty directory — never touches user files.
        let _ = fs::remove_dir(d);
    }
    (kept, rep)
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("ts_canary_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn generated_names_are_valid_unique_and_private() {
        let mut rng = rand::rngs::StdRng::seed_from_u64(1);
        let a = generate_names(&mut rng);
        let b = generate_names(&mut rng);
        assert_eq!(a.len(), 3);
        for n in a.iter().chain(&b) {
            assert!(is_valid_canary(n), "{n}");
            assert!(n.ends_with(".internal"), "never a public TLD: {n}");
        }
        assert_ne!(a, b, "unique per install");
        assert_eq!(a.iter().collect::<std::collections::HashSet<_>>().len(), 3);
        assert!(!is_valid_canary("vpn.example.com"));
        assert!(!is_valid_canary("-bad.corp.internal"));
    }

    #[test]
    fn matching_covers_exact_subdomain_and_search_suffix() {
        let names = vec!["vpn-abc123.corp-x1y2.internal".to_string()];
        assert!(matching_canary("VPN-abc123.corp-x1y2.internal.", &names).is_some());
        assert!(matching_canary("rdg.vpn-abc123.corp-x1y2.internal", &names).is_some());
        assert!(matching_canary("vpn-abc123.corp-x1y2.internal.home.lan", &names).is_some());
        assert!(matching_canary("vpn-abc123.corp-x1y2.internalx", &names).is_none());
        assert!(matching_canary("xvpn-abc123.corp-x1y2.internal", &names).is_none());
        assert!(matching_canary("", &names).is_none());
    }

    #[test]
    fn limiter_is_per_process_and_name() {
        let mut l = CanaryLimiter::default();
        assert!(l.should_alert(10, "a", 0.0));
        assert!(!l.should_alert(10, "a", 30.0));
        assert!(l.should_alert(11, "a", 30.0), "another process is a new finding");
        assert!(l.should_alert(10, "b", 30.0));
        assert!(l.should_alert(10, "a", REALERT_SECS + 1.0));
    }

    #[test]
    fn plant_then_remove_only_unmodified_files() {
        let dir = tmp("plant");
        let mut rng = rand::rngs::StdRng::seed_from_u64(2);
        let names = generate_names(&mut rng);
        let files = decoy_contents(&names, &mut rng);
        assert!(files[0].1.contains(&format!("full address:s:{}", names[0])));
        assert!(files.iter().all(|(_, c)| names.iter().any(|n| c.contains(n.as_str()))));

        let (planted, rep) = plant(&dir, &files, &[]);
        assert_eq!(planted.len(), 3);
        assert_eq!(rep.written.len(), 3);
        assert!(rep.dir_created);
        // Arming again is idempotent: our unmodified files count as present.
        let (again, rep2) = plant(&dir, &files, &planted);
        assert_eq!(again, planted);
        assert!(rep2.written.is_empty() && rep2.skipped.is_empty());

        // The user edits one decoy — disarm must keep it.
        fs::write(&planted[1].path, "my own notes").unwrap();
        let (kept, rep3) = remove(&planted, Some(&dir), true);
        assert_eq!(rep3.removed.len(), 2);
        assert_eq!(rep3.skipped.len(), 1);
        assert_eq!(kept.len(), 1);
        assert!(Path::new(&planted[1].path).exists(), "modified file kept");
        assert!(dir.exists(), "non-empty dir kept");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn never_overwrites_a_users_file_and_cleans_empty_dir() {
        let dir = tmp("user");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("servers.txt"), "the user's real list").unwrap();
        let mut rng = rand::rngs::StdRng::seed_from_u64(3);
        let names = generate_names(&mut rng);
        let (planted, rep) = plant(&dir, &decoy_contents(&names, &mut rng), &[]);
        assert_eq!(rep.skipped.len(), 1);
        assert!(!rep.dir_created);
        assert_eq!(fs::read_to_string(dir.join("servers.txt")).unwrap(), "the user's real list");
        assert_eq!(planted.len(), 2);
        let (_, rep2) = remove(&planted, Some(&dir), false);
        assert_eq!(rep2.removed.len(), 2);
        assert!(dir.join("servers.txt").exists());
        let _ = fs::remove_dir_all(&dir);

        // A directory we created and emptied is removed.
        let dir2 = tmp("empty");
        let (p2, r) = plant(&dir2, &decoy_contents(&names, &mut rng), &[]);
        assert!(r.dir_created);
        let _ = remove(&p2, Some(&dir2), true);
        assert!(!dir2.exists());
    }

    #[test]
    fn plant_reports_errors_instead_of_panicking() {
        // A path whose parent is a *file* can't be created.
        let f = tmp("errfile");
        fs::write(&f, "x").unwrap();
        let (planted, rep) = plant(&f.join("IT"), &[("a.txt", "b".into())], &[]);
        assert!(planted.is_empty());
        assert!(!rep.errors.is_empty());
        let _ = fs::remove_file(&f);
    }
}
