//! Program identity — name + publisher + where it lives
//! (INTELLIGENCE_BATCH2_PLAN C3, ATT&CK T1036.005 "Match Legitimate Name or Location").
//!
//! A process *name* is not an identity: anything can be called `discord.exe`.
//! Before this module, trust (`friend_processes`), learned baselines and
//! Zero-Trust policies all keyed on the bare name, so a lookalike dropped in a
//! user-writable folder inherited a real program's standing. The masquerade
//! check only covers a fixed list of system names; BINARY-SWAP only covers the
//! *same path*.
//!
//! An identity here is **(name, publisher, path class)**. The ledger remembers,
//! per name, the identities it has shown up as, across sessions
//! (`data/identity_ledger.json`), and judges a new one against the
//! *established* ones:
//!
//! - signed by P before, now **unsigned** anywhere → an impostor (sev 80);
//! - signed by P before, now signed by an **unrelated publisher** → sev 70;
//! - same publisher in a new location → silent (installers run from Temp,
//!   per-user installs are legitimate);
//! - unsigned → unsigned in a new location → silent (dev tools move);
//! - generic names (setup.exe, updater.exe, …) are never judged — many
//!   vendors ship them.
//!
//! Each (name, identity) is reported once, ever, and marked as an impostor so
//! it can never earn the real program's trust. Pure logic + a small store;
//! the caller feeds it only *final* signature verdicts.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::process_resolver::is_placeholder_name;
use crate::core::signer_ledger::same_publisher;

const MAX_NAMES: usize = 4000;
const MAX_IDENTITIES_PER_NAME: usize = 6;
const MAX_REPORTED: usize = 4000;
const MAX_DOWNLOADS: usize = 2000;
/// An identity counts as the program's usual self once it has been seen in
/// two sessions, or for an hour.
const ESTABLISHED_SESSIONS: u32 = 2;
const ESTABLISHED_SECS: f64 = 3600.0;
const FORGET_AFTER_SECS: f64 = 365.0 * 86_400.0;
const SAVE_THROTTLE_SECS: f64 = 15.0;

// ── Path class ─────────────────────────────────────────────────────

/// Where an executable lives, coarsely — what that location says about who
/// could have put it there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PathClass {
    /// Under the Windows folder (System32, SysWOW64, WinSxS, …).
    System,
    /// A folder under Windows that standard users can write to
    /// (`Windows\Tasks`, `Windows\Tracing`, `spool\drivers\color`, …):
    /// in the Windows folder, but not Windows' own files.
    WindowsWritable,
    /// Program Files / Program Files (x86).
    ProgramFiles,
    /// Microsoft Store (MSIX) apps under Program Files\WindowsApps.
    WindowsApps,
    /// Per-user installs: …\AppData\Local\Programs\ (VS Code, Discord, …).
    UserPrograms,
    /// Any other AppData folder.
    UserAppData,
    /// A temp folder (user or Windows).
    Temp,
    /// The Downloads folder.
    Downloads,
    /// Elsewhere in the user's profile (Desktop, Documents, …).
    UserProfile,
    /// C:\ProgramData.
    ProgramData,
    /// A folder created at the system drive's root (C:\tools\, C:\Python311\).
    RootFolder,
    /// A drive other than the system drive (USB stick, second disk).
    OtherDrive,
    /// A network share (UNC path).
    Network,
    Unknown,
}

impl PathClass {
    /// Plain-language name, for evidence lines and alerts.
    pub fn label(self) -> &'static str {
        match self {
            PathClass::System       => "the Windows folder",
            PathClass::WindowsWritable => "a Windows folder anyone can write to",
            PathClass::ProgramFiles => "Program Files",
            PathClass::WindowsApps  => "Microsoft Store apps",
            PathClass::UserPrograms => "a per-user install folder",
            PathClass::UserAppData  => "an app-data folder",
            PathClass::Temp         => "a Temp folder",
            PathClass::Downloads    => "Downloads",
            PathClass::UserProfile  => "your user folders",
            PathClass::ProgramData  => "ProgramData",
            PathClass::RootFolder   => "a folder on the system drive",
            PathClass::OtherDrive   => "another drive",
            PathClass::Network      => "a network share",
            PathClass::Unknown      => "an unknown location",
        }
    }

    /// Short tag for dense UI (pills, columns).
    pub fn tag(self) -> &'static str {
        match self {
            PathClass::System       => "WINDOWS",
            PathClass::WindowsWritable => "WINDOWS (WRITABLE)",
            PathClass::ProgramFiles => "PROGRAM FILES",
            PathClass::WindowsApps  => "STORE APP",
            PathClass::UserPrograms => "USER INSTALL",
            PathClass::UserAppData  => "APPDATA",
            PathClass::Temp         => "TEMP",
            PathClass::Downloads    => "DOWNLOADS",
            PathClass::UserProfile  => "USER FOLDER",
            PathClass::ProgramData  => "PROGRAMDATA",
            PathClass::RootFolder   => "ROOT FOLDER",
            PathClass::OtherDrive   => "OTHER DRIVE",
            PathClass::Network      => "NETWORK",
            PathClass::Unknown      => "UNKNOWN",
        }
    }

    /// Anyone running as the user (i.e. any malware the user ran) can write
    /// here without an elevation prompt.
    pub fn user_writable(self) -> bool {
        matches!(self, PathClass::UserAppData | PathClass::Temp | PathClass::WindowsWritable | PathClass::Downloads
            | PathClass::UserProfile | PathClass::ProgramData | PathClass::RootFolder
            | PathClass::OtherDrive | PathClass::Network)
    }

    /// Could something have replaced a file here without an elevation prompt?
    /// Wider than `user_writable`: a per-user install folder is where programs
    /// are installed *and* anything the user runs can rewrite it. For checks
    /// that look for tampering; "is it installed?" keeps `user_writable`.
    pub fn replaceable(self) -> bool {
        self.user_writable() || self == PathClass::UserPrograms
    }

    /// A location programs are *installed* to (needs an installer, or is
    /// the per-user install convention).
    pub fn established(self) -> bool {
        matches!(self, PathClass::System | PathClass::ProgramFiles
            | PathClass::WindowsApps | PathClass::UserPrograms)
    }

    /// Where downloaded or dropped files land first.
    pub fn staging(self) -> bool {
        matches!(self, PathClass::Temp | PathClass::Downloads)
    }
}

/// Folders under `\windows\` that standard users can write to (BATCH4 audit
/// #2), relative to the system drive, lower-case, with a trailing `\`.
const WINDOWS_WRITABLE: &[&str] = &[
    r"\windows\tasks\", r"\windows\tracing\", r"\windows\registration\crmlog\",
    r"\windows\system32\tasks\", r"\windows\system32\tasks_migrated\", r"\windows\syswow64\tasks\",
    r"\windows\system32\spool\drivers\color\", r"\windows\system32\spool\printers\",
    r"\windows\system32\spool\servers\", r"\windows\system32\com\dmp\", r"\windows\syswow64\com\dmp\",
    r"\windows\system32\fxstmp\", r"\windows\syswow64\fxstmp\",
    r"\windows\system32\microsoft\crypto\rsa\machinekeys\",
];

/// The system drive as a lower-case `"c:"`, from `%SystemDrive%`.
pub fn system_drive() -> String {
    std::env::var("SystemDrive").ok()
        .map(|s| s.trim().trim_end_matches('\\').to_ascii_lowercase())
        .filter(|s| s.len() == 2 && s.ends_with(':'))
        .unwrap_or_else(|| "c:".to_string())
}

/// Classify an executable path. `sys_drive` is `system_drive()` (passed in so
/// the rules are testable). Case-insensitive; accepts `/` separators and the
/// `\\?\` / `\??\` prefixes.
pub fn classify_path(path: &str, sys_drive: &str) -> PathClass {
    let mut p = path.trim().replace('/', "\\").to_ascii_lowercase();
    if p.is_empty() { return PathClass::Unknown; }
    for pre in [r"\\?\unc\", r"\??\unc\"] {
        if let Some(rest) = p.strip_prefix(pre) { return if rest.is_empty() { PathClass::Unknown } else { PathClass::Network }; }
    }
    for pre in [r"\\?\", r"\??\"] {
        if let Some(rest) = p.strip_prefix(pre) { p = rest.to_string(); break; }
    }
    if p.starts_with(r"\\") { return PathClass::Network; }
    let b = p.as_bytes();
    if b.len() < 3 || b[1] != b':' || b[2] != b'\\' || !b[0].is_ascii_alphabetic() {
        return PathClass::Unknown; // device paths, relative paths
    }
    let sd = sys_drive.to_ascii_lowercase();
    if !p.starts_with(&sd) { return PathClass::OtherDrive; }
    let rest = &p[2..]; // "\windows\…"
    if rest.contains(r"\appdata\local\temp\") || rest.starts_with(r"\windows\temp\") {
        return PathClass::Temp;
    }
    if WINDOWS_WRITABLE.iter().any(|w| rest.starts_with(w)) { return PathClass::WindowsWritable; }
    if rest.starts_with(r"\windows\") { return PathClass::System; }
    if rest.starts_with(r"\program files\windowsapps\") { return PathClass::WindowsApps; }
    if rest.starts_with(r"\program files\") || rest.starts_with(r"\program files (x86)\") {
        return PathClass::ProgramFiles;
    }
    if rest.starts_with(r"\programdata\") { return PathClass::ProgramData; }
    if rest.starts_with(r"\users\") {
        // Exactly \users\<name>\appdata\local\programs\ — the same text
        // deeper down (…\Downloads\AppData\Local\Programs\…) is a path trick
        // that used to pass as an installed program.
        let in_profile = rest[r"\users\".len()..].split_once('\\').map(|(_, t)| t).unwrap_or("");
        if in_profile.starts_with(r"appdata\local\programs\") { return PathClass::UserPrograms; }
        if rest.contains(r"\appdata\") { return PathClass::UserAppData; }
        if rest.contains(r"\downloads\") { return PathClass::Downloads; }
        return PathClass::UserProfile;
    }
    // One more path component before the file → a folder at the root.
    if rest[1..].contains('\\') { PathClass::RootFolder } else { PathClass::Unknown }
}

/// The file-name part of a path, lower-case ("C:\x\Foo.EXE" → "foo.exe").
pub fn exe_name(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).trim().to_ascii_lowercase()
}

// ── Identity ledger ────────────────────────────────────────────────

/// One way a program name has shown up.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Identity {
    /// Signing publisher; empty = unsigned.
    pub publisher:  String,
    pub class:      PathClass,
    pub first_seen: f64,
    pub last_seen:  f64,
    /// Sessions this identity was observed in.
    #[serde(default)]
    pub sessions:   u32,
    /// Reported as an impostor of this name — can never earn its trust.
    #[serde(default)]
    pub impostor:   bool,
}

impl Identity {
    pub fn established(&self, now: f64) -> bool {
        !self.impostor && (self.sessions >= ESTABLISHED_SESSIONS || now - self.first_seen >= ESTABLISHED_SECS)
    }

    fn matches(&self, publisher: &str, class: PathClass) -> bool {
        self.class == class && same_signer(&self.publisher, publisher)
    }

    /// "Google LLC in Program Files" / "unsigned in a Temp folder".
    pub fn describe(&self) -> String {
        describe(&self.publisher, self.class)
    }
}

fn same_signer(a: &str, b: &str) -> bool {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => true,
        (false, false) => same_publisher(a, b),
        _ => false,
    }
}

/// Plain description of a (publisher, class) pair.
pub fn describe(publisher: &str, class: PathClass) -> String {
    if publisher.is_empty() { format!("unsigned, in {}", class.label()) }
    else { format!("signed by {}, in {}", publisher, class.label()) }
}

/// What one observation meant.
#[derive(Debug, Clone, PartialEq)]
pub enum IdentityVerdict {
    /// Not judged (no path, placeholder name, …).
    Unjudged,
    /// First identity ever recorded for this name.
    New,
    /// Matches an identity already recorded.
    Known,
    /// A new identity that is fine next to the known ones (same publisher
    /// elsewhere, unsigned tool moved, generic name).
    Variant,
    /// A new identity that contradicts the program's usual self.
    Shift { usual: Identity, seen_publisher: String, seen_class: PathClass, severity: u8 },
}

/// How a (name, publisher, path) stands against the ledger — read-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Never observed (or no path).
    Unseen,
    /// Matches a recorded identity that is not an impostor.
    Usual,
    /// Matches a recorded identity that was reported as an impostor.
    Impostor,
}

/// Names shipped by many vendors — a different publisher is expected.
const GENERIC_NAMES: &[&str] = &[
    "setup.exe", "install.exe", "installer.exe", "uninstall.exe", "uninst.exe", "unins000.exe",
    "update.exe", "updater.exe", "autoupdate.exe", "launcher.exe", "helper.exe", "service.exe",
    "app.exe", "main.exe", "run.exe", "start.exe", "client.exe", "server.exe", "agent.exe",
    "crashpad_handler.exe", "crashreporter.exe", "elevate.exe", "node.exe", "python.exe",
    "pythonw.exe", "java.exe", "javaw.exe", "electron.exe", "cefsharp.browsersubprocess.exe",
    "qtwebengineprocess.exe", "bootstrapper.exe", "dotnet.exe", "git.exe", "ssh.exe", "curl.exe",
];

pub fn is_generic_name(name: &str) -> bool {
    let n = name.trim().to_ascii_lowercase();
    GENERIC_NAMES.contains(&n.as_str())
}

#[derive(Serialize, Deserialize, Default)]
struct IdentityFile {
    #[serde(default)]
    names: HashMap<String, Vec<Identity>>,
    #[serde(default)]
    reported: Vec<String>,
    /// Executable paths already reported by FRESH-DOWNLOAD (once each, ever).
    #[serde(default)]
    reported_downloads: Vec<String>,
}

pub struct IdentityLedger {
    path:        PathBuf,
    sys_drive:   String,
    names:       HashMap<String, Vec<Identity>>,
    reported:    HashSet<String>,
    downloads:   HashSet<String>,
    /// (name, publisher lower, class) already counted this session.
    session:     HashSet<(String, String, PathClass)>,
    dirty:       bool,
    last_save:   f64,
}

impl IdentityLedger {
    pub fn new(data_dir: &Path) -> Self {
        let mut l = Self {
            path: data_dir.join("identity_ledger.json"),
            sys_drive: system_drive(),
            names: HashMap::new(),
            reported: HashSet::new(),
            downloads: HashSet::new(),
            session: HashSet::new(),
            dirty: false,
            last_save: 0.0,
        };
        l.load();
        l
    }

    pub fn classify(&self, path: &str) -> PathClass { classify_path(path, &self.sys_drive) }
    pub fn len(&self) -> usize { self.names.len() }
    pub fn is_empty(&self) -> bool { self.names.is_empty() }

    /// Record a *final* signature verdict for `path` (never a provisional one)
    /// and judge it against the program's known identities.
    pub fn observe(&mut self, path: &str, signed: bool, signer: &str, now: f64) -> IdentityVerdict {
        let name = exe_name(path);
        if name.is_empty() || path.trim().is_empty() || is_placeholder_name(&name) {
            return IdentityVerdict::Unjudged;
        }
        let class = self.classify(path);
        let publisher = if signed { signer.trim().to_string() } else { String::new() };
        let skey = (name.clone(), publisher.to_ascii_lowercase(), class);
        let first_this_session = self.session.insert(skey);

        if !self.names.contains_key(&name) && self.names.len() >= MAX_NAMES { self.evict_oldest_name(); }
        let list = self.names.entry(name.clone()).or_default();

        if let Some(e) = list.iter_mut().find(|e| e.matches(&publisher, class)) {
            e.last_seen = now;
            if first_this_session { e.sessions = e.sessions.saturating_add(1); self.dirty = true; }
            return IdentityVerdict::Known;
        }

        let was_empty = list.is_empty();
        let verdict = if was_empty {
            IdentityVerdict::New
        } else if is_generic_name(&name) {
            IdentityVerdict::Variant
        } else {
            match judge(list, &publisher, class, now) {
                Some((usual, severity)) => IdentityVerdict::Shift {
                    usual, seen_publisher: publisher.clone(), seen_class: class, severity,
                },
                None => IdentityVerdict::Variant,
            }
        };
        let impostor = matches!(verdict, IdentityVerdict::Shift { .. });
        if list.len() >= MAX_IDENTITIES_PER_NAME {
            // Drop the stalest non-impostor record (impostor flags must stick).
            if let Some(i) = list.iter().enumerate()
                .filter(|(_, e)| !e.impostor)
                .min_by(|a, b| a.1.last_seen.partial_cmp(&b.1.last_seen).unwrap_or(std::cmp::Ordering::Equal))
                .map(|(i, _)| i)
            {
                list.remove(i);
            } else {
                list.remove(0);
            }
        }
        list.push(Identity { publisher: publisher.clone(), class, first_seen: now, last_seen: now, sessions: 1, impostor });
        self.dirty = true;

        // Report each (name, identity) once, ever.
        if let IdentityVerdict::Shift { .. } = verdict {
            let rkey = format!("{}|{}|{:?}", name, publisher.to_ascii_lowercase(), class);
            if !self.reported.insert(rkey) { return IdentityVerdict::Variant; }
            if self.reported.len() > MAX_REPORTED {
                // Unordered set: drop arbitrary old keys (their identity rows
                // keep the impostor flag, which is what matters).
                let drop: Vec<String> = self.reported.iter().take(self.reported.len() - MAX_REPORTED).cloned().collect();
                for k in drop { self.reported.remove(&k); }
            }
        }
        verdict
    }

    /// How (path, signature) stands against what's recorded — no mutation.
    pub fn standing(&self, path: &str, signed: bool, signer: &str) -> Standing {
        let name = exe_name(path);
        if name.is_empty() { return Standing::Unseen; }
        let class = self.classify(path);
        let publisher = if signed { signer.trim() } else { "" };
        match self.names.get(&name).and_then(|l| l.iter().find(|e| e.matches(publisher, class))) {
            Some(e) if e.impostor => Standing::Impostor,
            Some(_) => Standing::Usual,
            None => Standing::Unseen,
        }
    }

    /// Standing plus whether this identity is established, and — for an
    /// impostor — how the real program usually looks (for evidence text).
    pub fn standing_info(&self, path: &str, signed: bool, signer: &str, now: f64) -> (Standing, bool, Option<String>) {
        let name = exe_name(path);
        let class = self.classify(path);
        let publisher = if signed { signer.trim() } else { "" };
        let Some(list) = self.names.get(&name) else { return (Standing::Unseen, false, None) };
        match list.iter().find(|e| e.matches(publisher, class)) {
            Some(e) if e.impostor => {
                let usual = list.iter().filter(|u| u.established(now) && !u.publisher.is_empty())
                    .max_by_key(|u| u.sessions).map(Identity::describe);
                (Standing::Impostor, false, usual)
            }
            Some(e) => (Standing::Usual, e.established(now), None),
            None => (Standing::Unseen, false, None),
        }
    }

    /// When this identity (name + publisher + folder class) was first seen
    /// here; None if it was never recorded.
    pub fn first_seen(&self, path: &str, signed: bool, signer: &str) -> Option<f64> {
        let name = exe_name(path);
        let class = self.classify(path);
        let publisher = if signed { signer.trim() } else { "" };
        self.names.get(&name)?.iter().find(|e| e.matches(publisher, class)).map(|e| e.first_seen)
    }

    /// May a program trusted *by name* (the trusted-programs list) have that
    /// trust for this binary? It must be a recorded, non-impostor identity;
    /// an unsigned copy qualifies only if no copy of that name was ever
    /// signed and it doesn't run from Temp/Downloads — so a lookalike can't
    /// inherit the real program's trust even on the first day.
    pub fn trust_ok(&self, path: &str, signed: bool, signer: &str) -> bool {
        if self.standing(path, signed, signer) != Standing::Usual { return false; }
        if signed { return true; }
        let name = exe_name(path);
        let any_signed = self.names.get(&name).map_or(false, |l| l.iter().any(|e| !e.publisher.is_empty()));
        !any_signed && !self.classify(path).staging()
    }

    /// The program's established identity, if one exists (for evidence text).
    pub fn usual(&self, name: &str, now: f64) -> Option<&Identity> {
        self.names.get(&name.trim().to_ascii_lowercase())?
            .iter()
            .filter(|e| e.established(now))
            .max_by(|a, b| (!a.publisher.is_empty(), a.sessions).cmp(&(!b.publisher.is_empty(), b.sessions)))
    }

    /// FRESH-DOWNLOAD bookkeeping: true the first time `path` is marked.
    pub fn mark_download_reported(&mut self, path: &str) -> bool {
        let key = path.trim().to_ascii_lowercase();
        if key.is_empty() || self.downloads.contains(&key) { return false; }
        if self.downloads.len() >= MAX_DOWNLOADS {
            if let Some(k) = self.downloads.iter().next().cloned() { self.downloads.remove(&k); }
        }
        self.downloads.insert(key);
        self.dirty = true;
        true
    }

    pub fn download_reported(&self, path: &str) -> bool {
        self.downloads.contains(&path.trim().to_ascii_lowercase())
    }

    fn evict_oldest_name(&mut self) {
        let oldest = self.names.iter()
            .map(|(k, v)| (k, v.iter().map(|e| e.last_seen).fold(0.0, f64::max)))
            .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(k, _)| k.clone());
        if let Some(k) = oldest { self.names.remove(&k); }
    }

    /// Forget identities unseen for a year (impostor flags included — the
    /// file they described is long gone).
    pub fn prune(&mut self, now: f64) {
        let before: usize = self.names.values().map(Vec::len).sum();
        for list in self.names.values_mut() {
            list.retain(|e| now - e.last_seen <= FORGET_AFTER_SECS);
        }
        self.names.retain(|_, l| !l.is_empty());
        if self.names.values().map(Vec::len).sum::<usize>() != before { self.dirty = true; }
    }

    // ── Persistence ────────────────────────────────────────────────

    fn load(&mut self) {
        let Some(text) = crate::utils::fsx::read_store(&self.path) else { return };
        match serde_json::from_str::<IdentityFile>(&text) {
            Ok(f) => {
                self.names = f.names.into_iter()
                    .filter(|(k, v)| !k.is_empty() && !v.is_empty() && !is_placeholder_name(k))
                    .map(|(k, mut v)| { v.truncate(MAX_IDENTITIES_PER_NAME); (k.to_ascii_lowercase(), v) })
                    .collect();
                self.reported = f.reported.into_iter().collect();
                self.downloads = f.reported_downloads.into_iter().map(|p| p.to_ascii_lowercase()).collect();
            }
            // Never overwrite a history we can't read — move it aside.
            Err(_) => { let _ = crate::utils::fsx::quarantine(&self.path); }
        }
    }

    pub fn save_if_dirty(&mut self, now: f64) {
        if !self.dirty || now - self.last_save < SAVE_THROTTLE_SECS { return; }
        self.persist();
        self.last_save = now;
        self.dirty = false;
    }

    pub fn flush(&self) { self.persist(); }

    fn persist(&self) {
        if let Some(parent) = self.path.parent() { let _ = fs::create_dir_all(parent); }
        let file = IdentityFile {
            names: self.names.clone(),
            reported: self.reported.iter().cloned().collect(),
            reported_downloads: self.downloads.iter().cloned().collect(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&file) {
            let _ = crate::utils::fsx::write_atomic(&self.path, json);
        }
    }
}

/// Judge a new (publisher, class) against the name's recorded identities.
/// Only an established *signed* identity can be contradicted: the usual self
/// being unsigned tells us nothing about who should sign it.
fn judge(list: &[Identity], publisher: &str, class: PathClass, now: f64) -> Option<(Identity, u8)> {
    let usual = list.iter()
        .filter(|e| e.established(now) && !e.publisher.is_empty())
        .max_by(|a, b| a.sessions.cmp(&b.sessions)
            .then(a.last_seen.partial_cmp(&b.last_seen).unwrap_or(std::cmp::Ordering::Equal)))?;
    if publisher.is_empty() {
        // The lookalike: a signed program's name on unsigned code.
        let sev = if class.replaceable() && !usual.class.user_writable() { 85 } else { 80 };
        return Some((usual.clone(), sev));
    }
    // Signed by someone else entirely — unless any established signed
    // identity of this name is the same publisher (a vendor with two certs).
    let any_same = list.iter()
        .filter(|e| e.established(now) && !e.publisher.is_empty())
        .any(|e| same_publisher(&e.publisher, publisher));
    if any_same { None } else { Some((usual.clone(), 70)) }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_per_user_install_folder_is_one_exact_place() {
        assert_eq!(classify_path(r"C:\Users\u\AppData\Local\Programs\App\app.exe", "c:"), PathClass::UserPrograms);
        // The same words under Downloads are a path trick, not an install.
        assert_eq!(classify_path(r"C:\Users\u\Downloads\AppData\Local\Programs\Google\Chrome\upd.exe", "c:"), PathClass::UserAppData);
    }

    fn c(p: &str) -> PathClass { classify_path(p, "c:") }

    #[test]
    fn path_classes_cover_the_usual_places() {
        assert_eq!(c(r"C:\Windows\System32\svchost.exe"), PathClass::System);
        assert_eq!(c(r"c:\windows\syswow64\cmd.exe"), PathClass::System);
        assert_eq!(c(r"C:\Windows\Temp\x.exe"), PathClass::Temp);
        // Folders under Windows that standard users can write to (audit #2).
        for p in [r"C:\Windows\Tasks\x.dll", r"C:\Windows\Tracing\x.dll", r"c:\windows\system32\spool\drivers\color\x.dll",
                  r"C:\Windows\System32\Tasks\x.dll", r"C:\Windows\SysWOW64\Tasks\x.dll",
                  r"C:\Windows\Registration\CRMLog\x.dll", r"C:\Windows\System32\com\dmp\x.dll"] {
            assert_eq!(c(p), PathClass::WindowsWritable, "{p}");
        }
        assert!(PathClass::WindowsWritable.user_writable() && !PathClass::WindowsWritable.established());
        assert_eq!(c(r"C:\Windows\System32\spool\drivers\x64\3\x.dll"), PathClass::System);
        assert_eq!(c(r"C:\Windows\TasksX\x.dll"), PathClass::System, "a whole folder name, not a prefix");
        assert_eq!(c(r"C:\Program Files\Google\Chrome\Application\chrome.exe"), PathClass::ProgramFiles);
        assert_eq!(c(r"C:\Program Files (x86)\Steam\steam.exe"), PathClass::ProgramFiles);
        assert_eq!(c(r"C:\Program Files\WindowsApps\Microsoft.X_1.0\app.exe"), PathClass::WindowsApps);
        assert_eq!(c(r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe"), PathClass::UserPrograms);
        assert_eq!(c(r"C:\Users\a\AppData\Local\Discord\app-1.0\Discord.exe"), PathClass::UserAppData);
        assert_eq!(c(r"C:\Users\a\AppData\Roaming\x\y.exe"), PathClass::UserAppData);
        assert_eq!(c(r"C:\Users\a\AppData\Local\Temp\7zS1\setup.exe"), PathClass::Temp);
        assert_eq!(c(r"C:\Users\a\Downloads\tool.exe"), PathClass::Downloads);
        assert_eq!(c(r"C:\Users\a\Desktop\tool.exe"), PathClass::UserProfile);
        assert_eq!(c(r"C:\ProgramData\x\y.exe"), PathClass::ProgramData);
        assert_eq!(c(r"C:\tools\nc.exe"), PathClass::RootFolder);
        assert_eq!(c(r"C:\nc.exe"), PathClass::Unknown);
        assert_eq!(c(r"D:\Games\game.exe"), PathClass::OtherDrive);
        assert_eq!(c(r"\\server\share\x.exe"), PathClass::Network);
        assert_eq!(c(r"\\?\UNC\server\share\x.exe"), PathClass::Network);
        assert_eq!(c(r"\\?\C:\Windows\System32\x.exe"), PathClass::System);
        assert_eq!(c("C:/Users/a/Downloads/x.exe"), PathClass::Downloads);
        assert_eq!(c(r"\Device\HarddiskVolume3\x.exe"), PathClass::Unknown);
        assert_eq!(c(""), PathClass::Unknown);
        // A different system drive.
        assert_eq!(classify_path(r"D:\Windows\System32\x.exe", "d:"), PathClass::System);
        assert_eq!(classify_path(r"C:\Windows\System32\x.exe", "d:"), PathClass::OtherDrive);
    }

    #[test]
    fn class_properties_are_consistent() {
        for k in [PathClass::System, PathClass::ProgramFiles, PathClass::WindowsApps, PathClass::UserPrograms] {
            assert!(k.established() && !k.user_writable(), "{k:?}");
            assert_eq!(k.replaceable(), k == PathClass::UserPrograms, "{k:?}: only a per-user install can be rewritten");
        }
        for k in [PathClass::Temp, PathClass::Downloads, PathClass::UserAppData, PathClass::RootFolder] {
            assert!(k.user_writable() && !k.established(), "{k:?}");
        }
        assert!(PathClass::Temp.staging() && PathClass::Downloads.staging() && !PathClass::UserAppData.staging());
        assert_eq!(exe_name(r"C:\x\Foo.EXE"), "foo.exe");
    }

    fn ledger() -> IdentityLedger {
        IdentityLedger {
            path: std::env::temp_dir().join("ts_identity_unused.json"),
            sys_drive: "c:".into(), names: HashMap::new(), reported: HashSet::new(),
            downloads: HashSet::new(), session: HashSet::new(), dirty: false, last_save: 0.0,
        }
    }

    const CHROME: &str = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    const FAKE: &str = r"C:\Users\a\AppData\Local\Temp\chrome.exe";

    #[test]
    fn an_unsigned_lookalike_of_an_established_program_is_an_impostor() {
        let mut l = ledger();
        assert_eq!(l.observe(CHROME, true, "Google LLC", 0.0), IdentityVerdict::New);
        // Not yet established (one session, < 1 h): a lookalike is not judged yet.
        assert_eq!(l.observe(FAKE, false, "", 60.0), IdentityVerdict::Variant);
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        match l.observe(FAKE, false, "", 7200.0) {
            IdentityVerdict::Shift { usual, severity, seen_class, .. } => {
                assert_eq!(usual.publisher, "Google LLC");
                assert_eq!(seen_class, PathClass::Temp);
                assert_eq!(severity, 85, "user-writable lookalike of an installed program");
            }
            v => panic!("expected a shift, got {v:?}"),
        }
        assert_eq!(l.standing(FAKE, false, ""), Standing::Impostor);
        assert_eq!(l.standing(CHROME, true, "Google Inc"), Standing::Usual, "legal suffix ignored");
        // Reported once, ever.
        l.session.clear();
        assert_eq!(l.observe(FAKE, false, "", 9000.0), IdentityVerdict::Known);
    }

    #[test]
    fn first_seen_is_per_identity() {
        let mut l = ledger();
        assert_eq!(l.first_seen(CHROME, true, "Google LLC"), None);
        l.observe(CHROME, true, "Google LLC", 50.0);
        l.observe(CHROME, true, "Google LLC", 90.0);
        assert_eq!(l.first_seen(CHROME, true, "Google LLC"), Some(50.0));
        assert_eq!(l.first_seen(CHROME, false, ""), None, "an unsigned copy is another identity");
        assert_eq!(l.first_seen(FAKE, true, "Google LLC"), None, "another folder class too");
    }

    #[test]
    fn a_different_publisher_is_a_shift_but_the_same_one_elsewhere_is_not() {
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        let per_user = r"C:\Users\a\AppData\Local\Google\Chrome\Application\chrome.exe";
        assert_eq!(l.observe(per_user, true, "Google Inc.", 7200.0), IdentityVerdict::Variant);
        match l.observe(r"C:\Users\a\Downloads\chrome.exe", true, "Totally Legit Software Ltd", 7300.0) {
            IdentityVerdict::Shift { severity, .. } => assert_eq!(severity, 70),
            v => panic!("expected a shift, got {v:?}"),
        }
    }

    #[test]
    fn unsigned_tools_moving_and_generic_names_stay_quiet() {
        let mut l = ledger();
        l.observe(r"C:\tools\mytool.exe", false, "", 0.0);
        assert_eq!(l.observe(r"C:\Users\a\Downloads\mytool.exe", false, "", 9000.0), IdentityVerdict::Variant);
        l.observe(r"C:\Program Files\Vendor\updater.exe", true, "Vendor Inc", 0.0);
        assert_eq!(l.observe(r"C:\Users\a\AppData\Local\Temp\updater.exe", false, "", 9000.0), IdentityVerdict::Variant);
        assert_eq!(l.observe(r"C:\x\<exited>", false, "", 1.0), IdentityVerdict::Unjudged);
        assert_eq!(l.observe("", false, "", 1.0), IdentityVerdict::Unjudged);
    }

    #[test]
    fn sessions_count_once_each_and_establish_an_identity() {
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        l.observe(CHROME, true, "Google LLC", 10.0); // same session: no increment
        assert_eq!(l.names["chrome.exe"][0].sessions, 1);
        assert!(l.usual("chrome.exe", 10.0).is_none(), "one short session isn't established");
        l.session.clear(); // next session
        l.observe(CHROME, true, "Google LLC", 20.0);
        assert_eq!(l.names["chrome.exe"][0].sessions, 2);
        assert!(l.usual("CHROME.EXE", 20.0).is_some());
    }

    #[test]
    fn caps_hold_and_impostor_flags_survive_eviction() {
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        l.observe(FAKE, false, "", 7200.0); // impostor
        // The same publisher in many different places: all legitimate variants.
        let places = [
            r"C:\Users\a\AppData\Local\Programs\G\chrome.exe", r"C:\Users\a\AppData\Roaming\G\chrome.exe",
            r"C:\Users\a\Downloads\chrome.exe", r"C:\Users\a\Desktop\chrome.exe",
            r"C:\ProgramData\G\chrome.exe", r"C:\G\chrome.exe", r"D:\G\chrome.exe",
            r"\\srv\s\chrome.exe", r"C:\Windows\G\chrome.exe",
        ];
        for (i, p) in places.iter().enumerate() {
            assert_eq!(l.observe(p, true, "Google LLC", 8000.0 + i as f64), IdentityVerdict::Variant, "{p}");
        }
        let list = &l.names["chrome.exe"];
        assert_eq!(list.len(), MAX_IDENTITIES_PER_NAME);
        assert!(list.iter().any(|e| e.impostor), "the impostor record is kept");
        assert!(l.mark_download_reported(r"C:\X\a.exe"));
        assert!(!l.mark_download_reported(r"c:\x\A.exe"), "case-insensitive, once");
        assert!(l.download_reported(r"C:\X\A.EXE"));
    }

    #[test]
    fn persistence_round_trip_and_quarantine() {
        let dir = std::env::temp_dir().join(format!("ts_identity_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        {
            let mut l = IdentityLedger::new(&dir);
            l.observe(CHROME, true, "Google LLC", 0.0);
            l.observe(FAKE, false, "", 7200.0);
            l.mark_download_reported(r"C:\x\y.exe");
            l.flush();
        }
        let l2 = IdentityLedger::new(&dir);
        assert_eq!(l2.len(), 1);
        assert_eq!(l2.standing(FAKE, false, ""), Standing::Impostor);
        assert!(l2.download_reported(r"C:\x\y.exe"));
        fs::write(dir.join("identity_ledger.json"), b"{ nope").unwrap();
        let l3 = IdentityLedger::new(&dir);
        assert!(l3.is_empty());
        assert!(!dir.join("identity_ledger.json").exists(), "moved aside, not overwritten");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn name_trust_holds_to_the_identity() {
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        assert!(l.trust_ok(CHROME, true, "Google LLC"));
        // Day one: the real program isn't established yet, but a signed copy
        // exists, so an unsigned one still can't take its trust.
        l.observe(FAKE, false, "", 10.0);
        assert_eq!(l.standing(FAKE, false, ""), Standing::Usual, "not judged an impostor yet");
        assert!(!l.trust_ok(FAKE, false, ""));
        assert!(!l.trust_ok(r"C:\never\seen.exe", true, "X"), "unrecorded binaries never qualify");
        // An unsigned-only tool may keep its trust — but not from Downloads.
        l.observe(r"C:\tools\mine.exe", false, "", 0.0);
        assert!(l.trust_ok(r"C:\tools\mine.exe", false, ""));
        l.observe(r"C:\Users\a\Downloads\mine.exe", false, "", 0.0);
        assert!(!l.trust_ok(r"C:\Users\a\Downloads\mine.exe", false, ""));
        // Standing info names the usual self for an impostor.
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        l.observe(FAKE, false, "", 7200.0);
        let (st, est, usual) = l.standing_info(FAKE, false, "", 7200.0);
        assert_eq!((st, est), (Standing::Impostor, false));
        assert_eq!(usual.as_deref(), Some("signed by Google LLC, in Program Files"));
        let (st, est, _) = l.standing_info(CHROME, true, "Google LLC", 7200.0);
        assert_eq!((st, est), (Standing::Usual, true));
    }

    #[test]
    fn prune_forgets_a_year_old_identity() {
        let mut l = ledger();
        l.observe(CHROME, true, "Google LLC", 0.0);
        l.prune(FORGET_AFTER_SECS + 10.0);
        assert!(l.is_empty());
    }
}
