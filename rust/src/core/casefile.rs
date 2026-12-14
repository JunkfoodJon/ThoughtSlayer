//! Case file — everything ThoughtSlayer knows about one program, on paper
//! (INTELLIGENCE_BATCH2 A4).
//!
//! When something looks wrong, the useful next step is often to *show*
//! someone: a friend who knows computers, an IT desk, a forum. Screenshots of
//! a live table don't travel well. One click writes
//! `data\cases\<time>-<program>.html` (self-contained, printable, no scripts
//! or outside resources — the Field Guide's look) and a `.json` beside it for
//! tools. Nothing is sent anywhere; the files stay in the data folder, and
//! the folder keeps at most `MAX_CASE_FILES` pairs.
//!
//! Pure: the app gathers a `CaseFile`, this renders it.

use serde::Serialize;

/// Oldest case files beyond this many (per extension) are removed.
pub const MAX_CASE_FILES: usize = 100;

/// One live connection of the program.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CaseConn {
    pub remote:   String,
    /// Host name it resolved to, when known.
    pub host:     String,
    pub port:     u16,
    pub state:    String,
    pub verdict:  String,
    pub country:  String,
    pub network:  String,
    pub opened:   String,
    pub sent:     u64,
    pub received: u64,
    /// "you were using it" / "on its own" / "".
    pub intent:   String,
    /// The evidence ledger, strongest first: (weight, fact).
    pub evidence: Vec<(i16, String)>,
}

/// One file the program runs from (a name can run from several — "2+ copies").
#[derive(Debug, Clone, Serialize, Default)]
pub struct CaseFileFacts {
    pub path:      String,
    pub pids:      Vec<u32>,
    pub signature: String,
    pub location:  String,
    pub sha256:    String,
    /// Mark-of-the-Web: where the file was downloaded from, if known.
    pub download:  String,
    /// What the file says about itself (company / product) — not verified.
    pub claims:    String,
}

/// Everything in one case file.
#[derive(Debug, Clone, Serialize, Default)]
pub struct CaseFile {
    pub generated:   String,
    /// Why it was written ("IMPOSTOR: …", or "saved from the MONITOR").
    pub headline:    String,
    pub program:     String,
    pub pids:        Vec<u32>,
    /// Every file the program runs from, with its own signature.
    pub files:       Vec<CaseFileFacts>,
    /// Windows services running inside it.
    pub services:    String,
    /// How it was started, with secret-looking values redacted.
    pub command:     String,
    /// Parent programs, nearest first.
    pub lineage:     Vec<String>,
    pub connections: Vec<CaseConn>,
    /// Recent history from the connection log: (time, line).
    pub history:     Vec<(String, String)>,
    pub alerts:      Vec<(String, String)>,
    pub incidents:   Vec<String>,
    pub actions:     Vec<(String, String)>,
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < U.len() - 1 { v /= 1024.0; u += 1; }
    if u == 0 { format!("{} B", b) } else { format!("{:.1} {}", v, U[u]) }
}

/// "20260926-164800-chrome.exe": safe as a file name, sorts by time.
pub fn file_stem(program: &str, stamp: &str) -> String {
    let p: String = program.chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' { c } else { '_' })
        .take(60).collect();
    let p = p.trim_matches('.');
    format!("{}-{}", stamp, if p.is_empty() { "program" } else { p })
}

pub fn to_json(c: &CaseFile) -> String {
    serde_json::to_string_pretty(c).unwrap_or_else(|_| "{}".into())
}

/// Self-contained, printable HTML (no scripts, no external resources).
pub fn to_html(c: &CaseFile) -> String {
    let mut h = String::with_capacity(32 * 1024);
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n");
    h.push_str(&format!("<title>ThoughtSlayer case \u{2014} {}</title>\n<style>\n", esc(&c.program)));
    h.push_str(":root{--bg:#050505;--card:#0d0c08;--ink:#d8d4c4;--dim:#8d8870;--gold:#e8c860;--rule:#2a2618;\
--pos:#78c480;--neg:#e8705a}\n\
body{background:var(--bg);color:var(--ink);font:14px/1.5 Consolas,'Cascadia Mono',monospace;margin:0 auto;max-width:1100px;padding:24px 16px}\n\
h1{color:var(--gold);letter-spacing:.08em;margin:0}h2{color:var(--gold);border-bottom:1px solid var(--rule);padding-bottom:4px;margin-top:32px}\n\
.sub{color:var(--dim)}.card{background:var(--card);border:1px solid var(--rule);border-radius:6px;padding:12px 16px;margin:12px 0;break-inside:avoid}\n\
table{border-collapse:collapse;width:100%}th{color:var(--dim);text-align:left;font-weight:normal;border-bottom:1px solid var(--rule);padding:4px 8px}\n\
td{padding:4px 8px;border-bottom:1px solid #16140c;vertical-align:top}dt{color:var(--dim);margin-top:6px}dd{margin:0}\n\
.pos{color:var(--pos)}.neg{color:var(--neg)}.ev{font-size:12px;color:var(--dim)}\n\
@media print{:root{--bg:#fff;--card:#fff;--ink:#111;--dim:#555;--gold:#6a5200;--rule:#bbb;--pos:#1a7a3a;--neg:#b24a10}body{max-width:none}}\n\
</style></head><body>\n");
    h.push_str(&format!("<h1>CASE \u{2014} {}</h1>\n", esc(&c.program)));
    h.push_str(&format!("<p class=\"sub\">Written by ThoughtSlayer on {}. Everything here was observed on this computer; nothing was looked up online.</p>\n", esc(&c.generated)));
    if !c.headline.is_empty() { h.push_str(&format!("<div class=\"card\"><b>{}</b></div>\n", esc(&c.headline))); }

    h.push_str("<h2>The program</h2>\n<div class=\"card\"><dl>\n");
    let row = |h: &mut String, k: &str, v: &str| {
        if !v.trim().is_empty() { h.push_str(&format!("<dt>{}</dt><dd>{}</dd>\n", esc(k), esc(v))); }
    };
    row(&mut h, "Processes (PID)", &c.pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "));
    row(&mut h, "Windows services inside", &c.services);
    row(&mut h, "Command line (secrets redacted)", &c.command);
    row(&mut h, "Started by (nearest first)", &c.lineage.join(" \u{2190} "));
    if c.files.len() > 1 {
        h.push_str(&format!("<dt>Copies</dt><dd>This name runs from {} different files \u{2014} compare their signatures below.</dd>\n", c.files.len()));
    }
    h.push_str("</dl></div>\n");
    if c.files.is_empty() {
        h.push_str("<p class=\"sub\">Windows didn't say which file this program runs from (Administrator needed).</p>\n");
    }
    for f in &c.files {
        h.push_str("<div class=\"card\"><dl>\n");
        row(&mut h, "File", &f.path);
        row(&mut h, "Processes (PID)", &f.pids.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(", "));
        row(&mut h, "Signature", &f.signature);
        row(&mut h, "Says it is (not verified)", &f.claims);
        row(&mut h, "Location", &f.location);
        row(&mut h, "SHA-256", &f.sha256);
        row(&mut h, "Downloaded", &f.download);
        h.push_str("</dl></div>\n");
    }

    h.push_str(&format!("<h2>Live connections ({})</h2>\n", c.connections.len()));
    if c.connections.is_empty() {
        h.push_str("<p class=\"sub\">None open when this file was written.</p>\n");
    } else {
        h.push_str("<table><tr><th>Remote</th><th>Port</th><th>State</th><th>Verdict</th><th>Where</th><th>Network</th><th>Opened</th><th>Sent / received</th></tr>\n");
        for x in &c.connections {
            let remote = if x.host.is_empty() || x.host == x.remote { esc(&x.remote) }
                         else { format!("{}<br><span class=\"ev\">{}</span>", esc(&x.remote), esc(&x.host)) };
            h.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} / {}</td></tr>\n",
                remote, x.port, esc(&x.state), esc(&x.verdict), esc(&x.country), esc(&x.network), esc(&x.opened),
                bytes(x.sent), bytes(x.received)));
            let mut facts: Vec<String> = Vec::new();
            if !x.intent.is_empty() { facts.push(esc(&x.intent)); }
            for (w, t) in &x.evidence {
                let cls = if *w > 0 { "pos" } else if *w < 0 { "neg" } else { "ev" };
                facts.push(format!("<span class=\"{}\">{:+}</span> {}", cls, w, esc(t)));
            }
            if !facts.is_empty() {
                h.push_str(&format!("<tr><td colspan=\"8\" class=\"ev\">Why: {}</td></tr>\n", facts.join(" &middot; ")));
            }
        }
        h.push_str("</table>\n");
    }

    let list = |h: &mut String, title: &str, items: &[(String, String)], empty: &str| {
        h.push_str(&format!("<h2>{} ({})</h2>\n", esc(title), items.len()));
        if items.is_empty() { h.push_str(&format!("<p class=\"sub\">{}</p>\n", esc(empty))); return; }
        h.push_str("<table>\n");
        for (t, m) in items { h.push_str(&format!("<tr><td class=\"ev\">{}</td><td>{}</td></tr>\n", esc(t), esc(m))); }
        h.push_str("</table>\n");
    };
    list(&mut h, "Alerts about it", &c.alerts, "No alerts named this program.");
    h.push_str(&format!("<h2>Incidents ({})</h2>\n", c.incidents.len()));
    if c.incidents.is_empty() { h.push_str("<p class=\"sub\">Not part of any incident.</p>\n"); }
    for i in &c.incidents { h.push_str(&format!("<div class=\"card\">{}</div>\n", esc(i))); }
    list(&mut h, "Actions taken", &c.actions, "Nothing was done about it yet.");
    list(&mut h, "Recent connection history", &c.history, "No history kept.");
    h.push_str("<p class=\"sub\">ThoughtSlayer \u{2014} network sentinel. This file is a snapshot; the app keeps watching.</p>\n");
    h.push_str("</body></html>\n");
    h
}

/// Keep the newest `keep` files of each kind in `dir` (by name: they start
/// with the time they were written).
pub fn prune_dir(dir: &std::path::Path, keep: usize) {
    for ext in ["html", "json"] {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        let mut names: Vec<std::path::PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path())
            .filter(|p| p.extension().and_then(|x| x.to_str()) == Some(ext))
            .collect();
        if names.len() <= keep { continue; }
        names.sort();
        let n = names.len() - keep;
        for p in names.into_iter().take(n) { let _ = std::fs::remove_file(p); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> CaseFile {
        CaseFile {
            generated: "2026-09-26 16:48".into(), headline: "IMPOSTOR: <b>chrome.exe</b> in Temp".into(),
            program: "chrome.exe".into(), pids: vec![42, 43],
            files: vec![CaseFileFacts { path: r"C:\Users\a\AppData\Local\Temp\chrome.exe".into(), pids: vec![42],
                                        signature: "not signed".into(), location: "a Temp folder".into(), ..Default::default() },
                        CaseFileFacts { path: r"C:\Program Files\Google\Chrome\Application\chrome.exe".into(), pids: vec![43],
                                        signature: "signed by Google LLC".into(), ..Default::default() }],
            connections: vec![CaseConn { remote: "1.2.3.4".into(), host: "evil.example".into(), port: 443,
                state: "ESTABLISHED".into(), verdict: "UNKNOWN".into(), sent: 2048, received: 10,
                evidence: vec![(-20, "not signed by any publisher".into()), (10, "you were using it".into())],
                ..Default::default() }],
            alerts: vec![("16:40".into(), "IMPOSTOR: chrome.exe".into())],
            ..Default::default()
        }
    }

    #[test]
    fn html_is_self_contained_and_escaped() {
        let h = to_html(&sample());
        assert!(h.starts_with("<!DOCTYPE html>"));
        assert!(!h.contains("<script") && !h.contains("http://") && !h.contains("https://"), "nothing external");
        assert!(h.contains("&lt;b&gt;chrome.exe&lt;/b&gt;"), "headline escaped");
        assert!(h.contains("evil.example"));
        assert!(h.contains("2.0 KB / 10 B"));
        assert!(h.contains("class=\"neg\">-20</span> not signed"));
        assert!(h.contains("Nothing was done about it yet."));
        assert!(h.contains("runs from 2 different files"), "copies are called out");
        assert!(h.contains("signed by Google LLC") && h.contains("not signed"), "each copy with its own signature");
    }

    #[test]
    fn json_round_trips_the_facts() {
        let j = to_json(&sample());
        let v: serde_json::Value = serde_json::from_str(&j).unwrap();
        assert_eq!(v["program"], "chrome.exe");
        assert_eq!(v["connections"][0]["evidence"][0][0], -20);
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(file_stem("chrome.exe", "20260926-164800"), "20260926-164800-chrome.exe");
        assert_eq!(file_stem(r"..\..\evil:name?.exe", "t"), "t-_.._evil_name_.exe");
        assert_eq!(file_stem("", "t"), "t-program");
    }

    #[test]
    fn the_folder_keeps_the_newest() {
        let dir = std::env::temp_dir().join(format!("ts_cases_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..5 {
            std::fs::write(dir.join(format!("2026092{}-x.html", i)), "x").unwrap();
            std::fs::write(dir.join(format!("2026092{}-x.json", i)), "x").unwrap();
        }
        prune_dir(&dir, 2);
        let mut left: Vec<String> = std::fs::read_dir(&dir).unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        left.sort();
        assert_eq!(left, vec!["20260923-x.html", "20260923-x.json", "20260924-x.html", "20260924-x.json"]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
