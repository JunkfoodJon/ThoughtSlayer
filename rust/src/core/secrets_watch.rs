//! Browser-secrets access watch (INTELLIGENCE_BATCH3_PLAN P2, ATT&CK
//! T1555.003 "Credentials from Web Browsers").
//!
//! Password and cookie stealers mostly *read the browser's files*: saved
//! passwords (`Login Data`, `logins.json`), cookies (`Cookies`,
//! `cookies.sqlite`), autofill and cards (`Web Data`) and the key that unlocks
//! them (`Local State`, `key4.db`). The Kernel-File sensor (`etw::FileMonitor`)
//! reports who opened one; this module decides whether that opener has any
//! business there:
//!
//! - **the browser that owns the profile** — its program sits in the same
//!   `<vendor>\<product>` folder as the profile (`Google\Chrome\User Data` ↔
//!   `Google\Chrome\Application\chrome.exe`), or it is a signed, known browser
//!   (which also covers importing from another browser);
//! - **its helpers** — signed programs from the same vendor folder (updater,
//!   crash handler, elevation service);
//! - **Windows' indexer and Defender, and a short list of backup tools**;
//! - **a program you have a tuning rule for**.
//!
//! Anything else is reported once per (program, browser) per session, grouped
//! over a short burst so "the key, then the passwords, then the cookies"
//! reads as one finding. Pure except `load_device_map` (QueryDosDeviceW).

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::core::identity::PathClass;

/// The signal tag (also the tuning-rule tag).
pub const TAG: &str = "BROWSER-SECRETS";
/// Stores opened by one program within this window form one finding.
pub const BURST_SECS: f64 = 3.0;
/// A finding waits at most this long for the opener's signature verdict.
pub const SIGNATURE_WAIT_SECS: f64 = 30.0;
const MAX_REPORTED: usize = 1000;
const MAX_BURSTS: usize = 64;

// ── What was opened ────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Store {
    /// The key that decrypts the others (Chromium `Local State`, Gecko `key4.db`).
    Key,
    Passwords,
    Cookies,
    Autofill,
}

impl Store {
    pub fn label(self) -> &'static str {
        match self {
            Store::Key       => "encryption key",
            Store::Passwords => "saved passwords",
            Store::Cookies   => "cookies (logged-in sessions)",
            Store::Autofill  => "autofill and saved cards",
        }
    }
}

/// A browser secret store, identified from its path.
#[derive(Debug, Clone, PartialEq)]
pub struct SecretFile {
    pub store:   Store,
    /// Everyday name ("Chrome", "Edge", "Firefox", "Helium").
    pub browser: String,
    /// Lower-case vendor folder ("google", "microsoft", "mozilla", "imput"),
    /// or the product itself when it sits straight under AppData ("vivaldi").
    pub vendor:  String,
    /// Lower-case product folder ("chrome", "edge", "firefox", "opera stable").
    pub product: String,
    /// Store / MSIX package family folder, lower-case, when the profile lives
    /// in one ("thebrowsercompany.arc").
    pub package: Option<String>,
}

fn store_of(file: &str) -> Option<(Store, bool)> {
    // (store, chromium?) — Gecko names are distinct.
    Some(match file {
        "local state" => (Store::Key, true),
        "login data" | "login data for account" => (Store::Passwords, true),
        "cookies" => (Store::Cookies, true),
        "web data" => (Store::Autofill, true),
        "key4.db" => (Store::Key, false),
        "logins.json" => (Store::Passwords, false),
        "cookies.sqlite" => (Store::Cookies, false),
        _ => return None,
    })
}

fn display_name(product: &str) -> String {
    match product {
        "chrome" => "Chrome".into(),
        "edge" => "Edge".into(),
        "brave-browser" => "Brave".into(),
        "opera stable" | "opera gx stable" | "opera" => "Opera".into(),
        "firefox" => "Firefox".into(),
        p => {
            let mut c = p.chars();
            match c.next() { Some(f) => f.to_uppercase().chain(c).collect(), None => String::new() }
        }
    }
}

/// Identify a browser secret store from a Win32 path ("C:\Users\…"). None for
/// anything that isn't one (the sensor's filter is a cheap superset of this).
pub fn classify_secret(path: &str) -> Option<SecretFile> {
    let p = path.trim().replace('/', "\\").to_ascii_lowercase();
    let parts: Vec<&str> = p.split('\\').filter(|s| !s.is_empty()).collect();
    let file = *parts.last()?;
    let (store, chromium) = store_of(file)?;
    let package = parts.iter().position(|s| *s == "packages")
        .and_then(|i| parts.get(i + 1))
        .map(|f| f.split('_').next().unwrap_or(f).to_string());
    // The two folders before the profile marker name the browser.
    let (vendor, product) = if chromium {
        if let Some(i) = parts.iter().position(|s| *s == "user data") {
            let product = parts.get(i.checked_sub(1)?)?.to_string();
            let before = i.checked_sub(2).and_then(|j| parts.get(j)).copied().unwrap_or("");
            let vendor = if matches!(before, "local" | "roaming" | "locallow" | "") { product.clone() } else { before.to_string() };
            (vendor, product)
        } else if let Some(i) = parts.iter().position(|s| *s == "opera software") {
            ("opera software".to_string(), parts.get(i + 1)?.to_string())
        } else {
            return None;
        }
    } else {
        let i = parts.iter().position(|s| *s == "profiles")?;
        let product = parts.get(i.checked_sub(1)?)?.to_string();
        let before = i.checked_sub(2).and_then(|j| parts.get(j)).copied().unwrap_or("");
        let vendor = if matches!(before, "local" | "roaming" | "locallow" | "") { product.clone() } else { before.to_string() };
        (vendor, product)
    };
    // Chromium "Cookies" must sit in a profile folder (…\User Data\Default\…),
    // not be the "User Data" folder's own name.
    Some(SecretFile { store, browser: display_name(&product), vendor, product, package })
}

// ── Device paths ───────────────────────────────────────────────────

/// "\Device\HarddiskVolume3\Users\…" → "C:\Users\…", given the
/// (device, drive) pairs from `load_device_map` (device lower-case).
pub fn nt_to_dos(nt: &str, map: &[(String, String)]) -> Option<String> {
    let lower = nt.to_ascii_lowercase();
    map.iter()
        .filter(|(dev, _)| lower.starts_with(dev.as_str()) && lower[dev.len()..].starts_with('\\'))
        .max_by_key(|(dev, _)| dev.len())
        .map(|(dev, drive)| format!("{}{}", drive, &nt[dev.len()..]))
}

/// Drive letters and the NT devices behind them (A: … Z:).
#[cfg(windows)]
pub fn load_device_map() -> Vec<(String, String)> {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryDosDeviceW(device: *const u16, target: *mut u16, max: u32) -> u32;
    }
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let name: Vec<u16> = format!("{}:", letter as char).encode_utf16().chain(std::iter::once(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 { continue; }
        // A MULTI_SZ: the first string is the current mapping.
        let first = buf[..n].split(|&u| u == 0).next().unwrap_or(&[]);
        if first.is_empty() { continue; }
        out.push((String::from_utf16_lossy(first).to_ascii_lowercase(), format!("{}:", letter as char)));
    }
    out
}

#[cfg(not(windows))]
pub fn load_device_map() -> Vec<(String, String)> { Vec::new() }

// ── Who opened it ──────────────────────────────────────────────────

/// Browser programs (signed, not impostors) — owners of their own profile,
/// importers of another's.
const BROWSERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe",
    "arc.exe", "thunderbird.exe", "waterfox.exe", "librewolf.exe", "floorp.exe", "zen.exe", "helium.exe",
    "chromium.exe", "thorium.exe", "iridium.exe", "duckduckgo.exe", "whale.exe", "yandex.exe",
];

/// Windows programs that read every file for a living (indexing, scanning).
const SYSTEM_READERS: &[&str] = &[
    "searchindexer.exe", "searchprotocolhost.exe", "searchfilterhost.exe",
    "msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe", "mpcmdrun.exe",
];

/// Backup tools (signed) that copy whole profiles.
const BACKUP_TOOLS: &[&str] = &[
    "bztransmit.exe", "bzfilelist.exe", "bzbackup.exe", "crashplanservice.exe", "reflect.exe",
    "reflectservice.exe", "veeam.endpoint.service.exe", "trueimagehomeservice.exe", "syncbackpro.exe",
];

/// Everything the app knows about the opener.
#[derive(Debug, Clone, Default)]
pub struct Opener {
    pub pid:       u32,
    /// Exe name ("chrome.exe"); may be empty when Windows wouldn't name it.
    pub name:      String,
    /// Full image path; may be empty.
    pub path:      String,
    /// None = the signature verdict isn't known.
    pub signed:    Option<bool>,
    pub publisher: String,
    pub class:     Option<PathClass>,
    /// Mark of the Web from the last week.
    pub fresh_download: bool,
    /// The identity ledger has flagged this copy as an impostor.
    pub impostor:  bool,
    /// You have a BROWSER-SECRETS tuning rule for it.
    pub tuned:     bool,
}

impl Opener {
    fn lower_path(&self) -> String { self.path.replace('/', "\\").to_ascii_lowercase() }
    fn exe(&self) -> String {
        let n = if self.name.is_empty() { crate::core::identity::exe_name(&self.path) } else { self.name.to_ascii_lowercase() };
        n.trim().to_string()
    }
}

/// Why an opener is fine, or how bad it is.
#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    Allowed(&'static str),
    Suspicious { severity: u8, why: Vec<String> },
}

/// Does `o` belong to the browser that keeps `s`?
fn owner(s: &SecretFile, o: &Opener) -> Option<&'static str> {
    let p = o.lower_path();
    if p.is_empty() { return None; }
    let signed = o.signed == Some(true);
    // Same <vendor>\<product> folder as the profile (Chromium layout, incl.
    // per-user installs): …\Google\Chrome\Application\chrome.exe.
    let pair = if s.vendor == s.product { format!("\\{}\\application\\", s.product) }
               else { format!("\\{}\\{}\\", s.vendor, s.product) };
    if p.contains(&pair) && (signed || matches!(o.class, Some(PathClass::ProgramFiles | PathClass::UserPrograms | PathClass::WindowsApps))) {
        return Some("the browser that owns this profile");
    }
    if p.contains(&pair) && s.vendor == s.product {
        return Some("the browser that owns this profile (its own folder)");
    }
    // The browser's own package (Store/MSIX browsers).
    if let Some(pkg) = &s.package {
        if signed && p.contains(&format!("\\{}_", pkg)) { return Some("the browser's own app package"); }
    }
    if signed && BROWSERS.contains(&o.exe().as_str()) {
        return Some("a browser (its own profile, or importing from another browser)");
    }
    // Helpers from the same vendor folder: updater, crash handler, services.
    if signed {
        let vendor_word = s.vendor.split_whitespace().next().unwrap_or(&s.vendor);
        if !vendor_word.is_empty() && p.split('\\').any(|c| c.split_whitespace().next() == Some(vendor_word)) {
            return Some("a signed helper from the browser's maker");
        }
    }
    None
}

/// The rules, pure.
pub fn judge(s: &SecretFile, o: &Opener) -> Verdict {
    if o.impostor {
        return Verdict::Suspicious { severity: 90, why: vec!["it is an impostor of a program you have".into()] };
    }
    if let Some(r) = owner(s, o) { return Verdict::Allowed(r); }
    let exe = o.exe();
    let signed = o.signed == Some(true);
    if signed && SYSTEM_READERS.contains(&exe.as_str()) && matches!(o.class, Some(PathClass::System | PathClass::ProgramData | PathClass::ProgramFiles)) {
        return Verdict::Allowed("Windows search or Defender");
    }
    if signed && BACKUP_TOOLS.contains(&exe.as_str()) { return Verdict::Allowed("a backup tool"); }
    if o.tuned { return Verdict::Allowed("your rule"); }
    let mut why: Vec<String> = Vec::new();
    let mut severity: u8 = 60;
    match o.signed {
        Some(false) => { severity = 85; why.push("unsigned".into()); }
        None if o.path.is_empty() => { severity = 85; why.push("Windows wouldn't say which program it is".into()); }
        None => { severity = 85; why.push("its signature couldn't be checked".into()); }
        Some(true) => why.push(format!("signed by {}", if o.publisher.trim().is_empty() { "an unnamed publisher" } else { o.publisher.trim() })),
    }
    if let Some(c) = o.class.filter(|c| c.user_writable()) {
        severity = severity.max(85);
        why.push(format!("running from {}", c.label()));
    }
    if o.fresh_download {
        severity = severity.max(85);
        why.push("downloaded in the last week".into());
    }
    Verdict::Suspicious { severity, why }
}

// ── Grouping and dedupe ────────────────────────────────────────────

/// One program's opens over a short burst.
#[derive(Debug, Clone)]
pub struct Burst {
    pub opener:  Opener,
    pub first:   f64,
    /// (browser, store) opened, deduplicated.
    pub stores:  BTreeSet<(String, Store)>,
    /// A secret file (for the verdict — every store in a burst shares the
    /// same rules, but ownership is per browser).
    pub files:   Vec<SecretFile>,
}

/// A finished finding: one program, one or more browsers' stores.
#[derive(Debug, Clone, PartialEq)]
pub struct Finding {
    pub pid:       u32,
    pub program:   String,
    pub path:      String,
    pub severity:  u8,
    pub detail:    String,
    /// The stores, in plain words ("Chrome's saved passwords, encryption key").
    pub what:      String,
}

/// Session state: open bursts and what has been reported.
#[derive(Debug, Default)]
pub struct SecretsWatch {
    bursts:   HashMap<String, Burst>,
    reported: HashSet<String>,
}

impl SecretsWatch {
    pub fn new() -> Self { Self::default() }

    /// A watched store was opened by `o` at `now`.
    pub fn observe(&mut self, file: SecretFile, o: Opener, now: f64) {
        let key = if o.path.is_empty() { format!("pid:{}", o.pid) } else { o.lower_path() };
        if !self.bursts.contains_key(&key) && self.bursts.len() >= MAX_BURSTS { return; }
        let b = self.bursts.entry(key).or_insert_with(|| Burst { opener: o, first: now, stores: BTreeSet::new(), files: Vec::new() });
        if b.stores.insert((file.browser.clone(), file.store)) { b.files.push(file); }
    }

    /// Bursts whose window has closed. `refresh` re-reads the opener (the
    /// signature may have landed); a burst still missing its signature waits
    /// up to `SIGNATURE_WAIT_SECS`.
    pub fn due(&mut self, now: f64, mut refresh: impl FnMut(&Opener) -> Opener) -> Vec<Finding> {
        let keys: Vec<String> = self.bursts.iter()
            .filter(|(_, b)| now - b.first >= BURST_SECS).map(|(k, _)| k.clone()).collect();
        let mut out = Vec::new();
        for k in keys {
            let Some(b) = self.bursts.get_mut(&k) else { continue };
            b.opener = refresh(&b.opener);
            if b.opener.signed.is_none() && !b.opener.path.is_empty() && now - b.first < SIGNATURE_WAIT_SECS { continue; }
            let b = self.bursts.remove(&k).expect("present");
            if let Some(f) = self.finish(b) { out.push(f); }
        }
        out
    }

    fn finish(&mut self, b: Burst) -> Option<Finding> {
        // Judge per browser; keep the stores whose browser doesn't own the opener.
        let mut worst: Option<(u8, Vec<String>)> = None;
        let mut hit: Vec<&SecretFile> = Vec::new();
        for f in &b.files {
            if let Verdict::Suspicious { severity, why } = judge(f, &b.opener) {
                if worst.as_ref().map_or(true, |(s, _)| severity > *s) { worst = Some((severity, why)); }
                hit.push(f);
            }
        }
        let (mut severity, why) = worst?;
        // Once per (program, browser) per session.
        let prog = b.opener.exe();
        let prog_key = if b.opener.path.is_empty() { format!("pid:{}", b.opener.pid) } else { b.opener.lower_path() };
        hit.retain(|f| !self.reported.contains(&format!("{}|{}", prog_key, f.browser.to_ascii_lowercase())));
        if hit.is_empty() { return None; }
        if self.reported.len() >= MAX_REPORTED { self.reported.clear(); }
        for f in &hit { self.reported.insert(format!("{}|{}", prog_key, f.browser.to_ascii_lowercase())); }
        // The key together with what it unlocks is the stealer's shopping list.
        let has_key = hit.iter().any(|f| f.store == Store::Key);
        let has_loot = hit.iter().any(|f| matches!(f.store, Store::Passwords | Store::Cookies | Store::Autofill));
        if has_key && has_loot { severity = severity.saturating_add(5).min(100); }
        let what = describe_stores(&hit);
        let who = if prog.is_empty() || crate::core::process_resolver::is_placeholder_name(&prog) {
            format!("a program Windows wouldn't name (pid {})", b.opener.pid)
        } else {
            format!("{} (pid {})", b.opener.name.trim().is_empty().then(|| prog.clone()).unwrap_or_else(|| b.opener.name.clone()), b.opener.pid)
        };
        let pair = if has_key && has_loot { " \u{2014} the key together with what it unlocks is exactly what stealers take" } else { "" };
        let detail = format!(
            "BROWSER-SECRETS: {} opened {} ({}){} \u{2014} only the browser itself should read these files",
            who, what, why.join(", "), pair);
        Some(Finding { pid: b.opener.pid, program: prog, path: b.opener.path.clone(), severity, detail, what })
    }

    /// Open bursts (for tests / diagnostics).
    pub fn pending(&self) -> usize { self.bursts.len() }
}

/// "Chrome's saved passwords and encryption key; Edge's cookies (logged-in sessions)".
pub fn describe_stores(files: &[&SecretFile]) -> String {
    let mut by_browser: Vec<(String, BTreeSet<Store>)> = Vec::new();
    for f in files {
        match by_browser.iter_mut().find(|(b, _)| *b == f.browser) {
            Some((_, s)) => { s.insert(f.store); }
            None => by_browser.push((f.browser.clone(), [f.store].into_iter().collect())),
        }
    }
    by_browser.iter().map(|(b, stores)| {
        let labels: Vec<&str> = stores.iter().map(|s| s.label()).collect();
        let list = match labels.len() {
            0 => String::new(),
            1 => labels[0].to_string(),
            n => format!("{} and {}", labels[..n - 1].join(", "), labels[n - 1]),
        };
        format!("{}'s {}", b, list)
    }).collect::<Vec<_>>().join("; ")
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME_PW: &str = r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data";
    const CHROME_KEY: &str = r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Local State";
    const EDGE_CK: &str = r"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Profile 1\Network\Cookies";
    const FF_PW: &str = r"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\x.default-release\logins.json";

    fn opener(path: &str, signed: Option<bool>, publisher: &str, class: PathClass) -> Opener {
        Opener { pid: 77, name: crate::core::identity::exe_name(path), path: path.into(), signed,
                 publisher: publisher.into(), class: Some(class), ..Default::default() }
    }

    #[test]
    fn stores_and_browsers_are_named_from_the_path() {
        let s = classify_secret(CHROME_PW).unwrap();
        assert_eq!((s.store, s.browser.as_str(), s.vendor.as_str(), s.product.as_str()), (Store::Passwords, "Chrome", "google", "chrome"));
        assert_eq!(classify_secret(CHROME_KEY).unwrap().store, Store::Key);
        let e = classify_secret(EDGE_CK).unwrap();
        assert_eq!((e.store, e.browser.as_str(), e.vendor.as_str()), (Store::Cookies, "Edge", "microsoft"));
        let f = classify_secret(FF_PW).unwrap();
        assert_eq!((f.store, f.browser.as_str(), f.vendor.as_str()), (Store::Passwords, "Firefox", "mozilla"));
        let v = classify_secret(r"C:\Users\a\AppData\Local\Vivaldi\User Data\Default\Web Data").unwrap();
        assert_eq!((v.store, v.vendor.as_str(), v.product.as_str()), (Store::Autofill, "vivaldi", "vivaldi"));
        let o = classify_secret(r"C:\Users\a\AppData\Roaming\Opera Software\Opera Stable\Default\Login Data").unwrap();
        assert_eq!((o.browser.as_str(), o.vendor.as_str()), ("Opera", "opera software"));
        let arc = classify_secret(r"C:\Users\a\AppData\Local\Packages\TheBrowserCompany.Arc_ttt1ap7aakyb4\LocalCache\Local\Arc\User Data\Default\Cookies").unwrap();
        assert_eq!((arc.browser.as_str(), arc.package.as_deref()), ("Arc", Some("thebrowsercompany.arc")));
        assert!(classify_secret(r"C:\Users\a\Documents\Login Data").is_none());
        assert!(classify_secret(r"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\History").is_none());
        assert!(classify_secret("").is_none());
    }

    #[test]
    fn device_paths_map_to_drive_letters_longest_match_first() {
        let map = vec![
            (r"\device\harddiskvolume3".to_string(), "C:".to_string()),
            (r"\device\harddiskvolume30".to_string(), "E:".to_string()),
        ];
        assert_eq!(nt_to_dos(r"\Device\HarddiskVolume3\Users\a\x", &map).as_deref(), Some(r"C:\Users\a\x"));
        assert_eq!(nt_to_dos(r"\Device\HarddiskVolume30\Data\y", &map).as_deref(), Some(r"E:\Data\y"));
        assert_eq!(nt_to_dos(r"\Device\HarddiskVolume31\z", &map), None, "no partial-name match");
        assert_eq!(nt_to_dos(r"\Device\Mup\server\share\f", &map), None);
    }

    #[test]
    fn owners_helpers_and_system_readers_are_allowed() {
        let key = classify_secret(CHROME_KEY).unwrap();
        let chrome = opener(r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some(true), "Google LLC", PathClass::ProgramFiles);
        assert!(matches!(judge(&key, &chrome), Verdict::Allowed(_)));
        // A fork keeping the name chrome.exe in its own per-user folder (Helium), signed.
        let helium_file = classify_secret(r"C:\Users\a\AppData\Local\imput\Helium\User Data\Default\Cookies").unwrap();
        let helium = opener(r"C:\Users\a\AppData\Local\imput\Helium\Application\chrome.exe", Some(true), "imput LLC", PathClass::UserAppData);
        assert!(matches!(judge(&helium_file, &helium), Verdict::Allowed(_)));
        // …and unsigned but inside its own <product>\Application folder (Vivaldi-style layout).
        let viv_file = classify_secret(r"C:\Users\a\AppData\Local\Chromium\User Data\Default\Login Data").unwrap();
        let viv = opener(r"C:\Users\a\AppData\Local\Chromium\Application\chrome.exe", Some(false), "", PathClass::UserAppData);
        assert!(matches!(judge(&viv_file, &viv), Verdict::Allowed(_)));
        // The updater from the same vendor, signed.
        let upd = opener(r"C:\Program Files (x86)\Google\GoogleUpdater\131.0\updater.exe", Some(true), "Google LLC", PathClass::ProgramFiles);
        assert!(matches!(judge(&key, &upd), Verdict::Allowed(_)));
        // Firefox by name + signature; Edge importing Firefox passwords.
        let ff_file = classify_secret(FF_PW).unwrap();
        let ff = opener(r"C:\Program Files\Mozilla Firefox\firefox.exe", Some(true), "Mozilla Corporation", PathClass::ProgramFiles);
        assert!(matches!(judge(&ff_file, &ff), Verdict::Allowed(_)));
        let edge = opener(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", Some(true), "Microsoft Corporation", PathClass::ProgramFiles);
        assert!(matches!(judge(&ff_file, &edge), Verdict::Allowed(_)));
        // Windows Search and Defender.
        let idx = opener(r"C:\Windows\System32\SearchIndexer.exe", Some(true), "Microsoft Windows", PathClass::System);
        assert!(matches!(judge(&key, &idx), Verdict::Allowed(_)));
        let def = opener(r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18\MsMpEng.exe", Some(true), "Microsoft Corporation", PathClass::ProgramData);
        assert!(matches!(judge(&key, &def), Verdict::Allowed(_)));
    }

    #[test]
    fn strangers_are_suspicious_and_lookalikes_get_no_pass() {
        let pw = classify_secret(CHROME_PW).unwrap();
        // Unsigned in Temp.
        let t = opener(r"C:\Users\a\AppData\Local\Temp\x\svc.exe", Some(false), "", PathClass::Temp);
        match judge(&pw, &t) { Verdict::Suspicious { severity, why } => { assert_eq!(severity, 85); assert!(why.iter().any(|w| w == "unsigned")); } v => panic!("{v:?}") }
        // A browser name, unsigned, somewhere else: not a browser.
        let fake = opener(r"C:\Users\a\AppData\Roaming\chrome.exe", Some(false), "", PathClass::UserAppData);
        assert!(matches!(judge(&pw, &fake), Verdict::Suspicious { severity: 85, .. }));
        // A signed third party (password-manager import): a warning, not a siren.
        let pm = opener(r"C:\Program Files\SomePass\somepass.exe", Some(true), "SomePass Ltd", PathClass::ProgramFiles);
        assert!(matches!(judge(&pw, &pm), Verdict::Suspicious { severity: 60, .. }));
        // A LOLBin copying the locked file (esentutl /vss) is not a "Microsoft helper" of Chrome.
        let es = opener(r"C:\Windows\System32\esentutl.exe", Some(true), "Microsoft Windows", PathClass::System);
        assert!(matches!(judge(&pw, &es), Verdict::Suspicious { .. }));
        // An impostor never passes, even as chrome.exe in Chrome's folder.
        let mut imp = opener(r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some(true), "Evil Ltd", PathClass::ProgramFiles);
        imp.impostor = true;
        assert!(matches!(judge(&pw, &imp), Verdict::Suspicious { severity: 90, .. }));
        // Unknown signature / unnamed program: loud.
        let anon = Opener { pid: 5, ..Default::default() };
        assert!(matches!(judge(&pw, &anon), Verdict::Suspicious { severity: 85, .. }));
        // Your rule silences it.
        let mut tuned = pm.clone();
        tuned.tuned = true;
        assert_eq!(judge(&pw, &tuned), Verdict::Allowed("your rule"));
    }

    #[test]
    fn a_burst_is_one_finding_once_per_program_and_browser() {
        let mut w = SecretsWatch::new();
        let t = opener(r"C:\Users\a\Downloads\grab.exe", Some(false), "", PathClass::Downloads);
        w.observe(classify_secret(CHROME_KEY).unwrap(), t.clone(), 100.0);
        w.observe(classify_secret(CHROME_PW).unwrap(), t.clone(), 100.5);
        w.observe(classify_secret(CHROME_PW).unwrap(), t.clone(), 100.6); // repeat
        w.observe(classify_secret(EDGE_CK).unwrap(), t.clone(), 101.0);
        assert!(w.due(102.0, |o| o.clone()).is_empty(), "still inside the burst window");
        let f = w.due(103.5, |o| o.clone());
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, 90, "key + passwords together: 85 + 5");
        assert_eq!(f[0].what, "Chrome's encryption key and saved passwords; Edge's cookies (logged-in sessions)");
        assert!(f[0].detail.starts_with("BROWSER-SECRETS: grab.exe (pid 77) opened Chrome's encryption key"), "{}", f[0].detail);
        assert!(f[0].detail.contains("unsigned") && f[0].detail.contains("Downloads"));
        // Same program + browsers again this session: nothing new.
        w.observe(classify_secret(CHROME_PW).unwrap(), t.clone(), 200.0);
        assert!(w.due(210.0, |o| o.clone()).is_empty());
        // A new browser for the same program is reported.
        w.observe(classify_secret(FF_PW).unwrap(), t, 300.0);
        assert_eq!(w.due(310.0, |o| o.clone()).len(), 1);
    }

    #[test]
    fn the_browser_itself_never_becomes_a_finding() {
        let mut w = SecretsWatch::new();
        let chrome = opener(r"C:\Program Files\Google\Chrome\Application\chrome.exe", Some(true), "Google LLC", PathClass::ProgramFiles);
        for p in [CHROME_KEY, CHROME_PW] { w.observe(classify_secret(p).unwrap(), chrome.clone(), 1.0); }
        assert!(w.due(10.0, |o| o.clone()).is_empty());
        assert_eq!(w.pending(), 0);
    }

    #[test]
    fn a_finding_waits_for_the_signature_then_gives_up() {
        let mut w = SecretsWatch::new();
        let pending = opener(r"C:\Tools\x.exe", None, "", PathClass::RootFolder);
        w.observe(classify_secret(CHROME_PW).unwrap(), pending.clone(), 0.0);
        assert!(w.due(5.0, |o| o.clone()).is_empty());
        assert_eq!(w.pending(), 1, "held while the verdict is pending");
        // The verdict lands: signed third party in a root folder (user-writable) → 85.
        let f = w.due(6.0, |o| Opener { signed: Some(true), publisher: "Tools Inc".into(), ..o.clone() });
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, 85);
        // Never lands: judged after the wait, as unverifiable.
        let mut w = SecretsWatch::new();
        w.observe(classify_secret(CHROME_PW).unwrap(), pending, 0.0);
        assert!(w.due(20.0, |o| o.clone()).is_empty());
        assert_eq!(w.due(31.0, |o| o.clone())[0].severity, 85);
    }

    #[test]
    fn bursts_are_bounded() {
        let mut w = SecretsWatch::new();
        for i in 0..200 {
            let o = opener(&format!(r"C:\T\p{i}.exe"), Some(false), "", PathClass::RootFolder);
            w.observe(classify_secret(CHROME_PW).unwrap(), o, 0.0);
        }
        assert_eq!(w.pending(), MAX_BURSTS);
    }

    #[cfg(windows)]
    #[test]
    fn the_system_drive_has_a_device() {
        let map = load_device_map();
        let sd = crate::core::identity::system_drive().to_ascii_uppercase();
        assert!(map.iter().any(|(dev, d)| d.eq_ignore_ascii_case(&sd) && dev.starts_with(r"\device\")), "{map:?}");
    }
}
