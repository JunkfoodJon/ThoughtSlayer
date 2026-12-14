//! Tech-support scam guard (INTELLIGENCE_BATCH3_PLAN P1, ATT&CK T1219
//! "Remote Access Software").
//!
//! The most common real harm to non-experts is a caller who talks them into
//! installing a remote-control tool and then empties the bank account while
//! "fixing" the PC. The tools are legitimate and signed, so no signature or
//! reputation rule sees it. What *is* visible:
//!
//! - **the tool**: a small, fixed list of remote-control programs, matched by
//!   file name (download duplicates such as "AnyDesk (1).exe" included) or —
//!   so a renamed copy is still caught — by its vendor's signature;
//! - **a live session on this side**: the tool is *sending* a screen stream
//!   (upload-heavy and sustained, from ETW flow bytes), or someone dialled
//!   straight into it. When you control someone else's computer your copy
//!   *receives* the stream instead, so helping others never looks like this;
//! - **your say-so**: a session raises the banner until you answer "I started
//!   this" (a tuning rule for the tool + its publisher, visible and removable
//!   in TOOLS → TUNING). After that the tool is quiet — unless the copy now
//!   running arrived *after* you approved (downloaded or first seen later),
//!   because scammers have their victims fetch a fresh copy.
//!
//! Everything here is pure except the small session-history store
//! (`data/remote_sessions.json`, bounded by the fixed tool list).

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The signal tag (also the tuning-rule tag an approval writes).
pub const TAG: &str = "REMOTE-CONTROL";

// ── The tools ──────────────────────────────────────────────────────

/// One remote-control product.
#[derive(Debug)]
pub struct Tool {
    /// Stable key (store, dedupe).
    pub key:        &'static str,
    /// Its everyday name, as the banner says it.
    pub label:      &'static str,
    /// Exact file stems (lower-case, no ".exe").
    stems:          &'static [&'static str],
    /// Stem prefixes distinctive enough to own ("teamviewer…").
    prefixes:       &'static [&'static str],
    /// Signing publishers that make only remote-access software (so a renamed
    /// copy is still recognised). Never a publisher with other products.
    publishers:     &'static [&'static str],
}

/// The list. AnyDesk's name and publisher were verified on a real copy
/// (2026-09-26: AnyDesk 9.7.15, "AnyDesk Software GmbH"); the rest are the
/// vendors' documented process names — a wrong entry can only miss, never
/// raise a false alarm on its own (a session and your answer are still needed).
pub static TOOLS: &[Tool] = &[
    Tool { key: "anydesk", label: "AnyDesk", stems: &[], prefixes: &["anydesk"],
           publishers: &["anydesk software gmbh", "philandro software gmbh"] },
    Tool { key: "teamviewer", label: "TeamViewer",
           stems: &["tv_w32", "tv_x64"], prefixes: &["teamviewer"],
           publishers: &["teamviewer germany gmbh", "teamviewer gmbh", "teamviewer se"] },
    Tool { key: "quickassist", label: "Quick Assist", stems: &["quickassist"], prefixes: &[], publishers: &[] },
    Tool { key: "screenconnect", label: "ScreenConnect",
           stems: &[], prefixes: &["screenconnect", "connectwisecontrol"],
           publishers: &["connectwise, llc", "connectwise, inc."] },
    Tool { key: "rustdesk", label: "RustDesk", stems: &[], prefixes: &["rustdesk"], publishers: &["purslane ltd"] },
    Tool { key: "ultraviewer", label: "UltraViewer", stems: &[], prefixes: &["ultraviewer"],
           publishers: &["ducfabulous co.,ltd", "ducfabulous co., ltd"] },
    Tool { key: "supremo", label: "Supremo", stems: &[], prefixes: &["supremo"], publishers: &["nanosystems s.r.l."] },
    Tool { key: "ammyy", label: "Ammyy Admin", stems: &["aa_v3"], prefixes: &["ammyy"], publishers: &[] },
    Tool { key: "logmein", label: "LogMeIn Rescue",
           stems: &["lmi_rescue", "lmiguardiansvc", "logmein", "lmi_rescue_srv"], prefixes: &["logmeinrescue", "gotoassist", "g2ax_"],
           publishers: &[] },
    Tool { key: "splashtop", label: "Splashtop",
           stems: &["srservice", "srserver", "srmanager", "srfeature"], prefixes: &["splashtop"], publishers: &["splashtop inc."] },
    Tool { key: "zohoassist", label: "Zoho Assist", stems: &["za_connect", "zaservice"], prefixes: &["zohoassist"], publishers: &[] },
    Tool { key: "chromeremote", label: "Chrome Remote Desktop", stems: &["remoting_host", "remoting_desktop"], prefixes: &[], publishers: &[] },
    Tool { key: "hoptodesk", label: "HopToDesk", stems: &[], prefixes: &["hoptodesk"], publishers: &[] },
    Tool { key: "remoteutilities", label: "Remote Utilities", stems: &["rutserv", "rfusclient"], prefixes: &[],
           publishers: &["remote utilities llc", "usoris systems llc"] },
    Tool { key: "netsupport", label: "NetSupport", stems: &["client32"], prefixes: &[], publishers: &["netsupport ltd"] },
    Tool { key: "dwservice", label: "DWService", stems: &["dwagent", "dwagsvc"], prefixes: &[], publishers: &[] },
    Tool { key: "meshcentral", label: "MeshCentral", stems: &["meshagent"], prefixes: &[], publishers: &[] },
    Tool { key: "vnc", label: "VNC", stems: &["tvnserver", "winvnc", "vncserver", "vncserverui"], prefixes: &[],
           publishers: &["glavsoft llc", "realvnc ltd", "realvnc limited", "uvnc bvba"] },
];

/// Stems that name the tool only when its vendor signed the file: common
/// words other software also uses.
const NEEDS_PUBLISHER: &[&str] = &["client32"];

/// "C:\x\AnyDesk (1).EXE" → "anydesk": lower-case file stem with a browser's
/// duplicate-download suffix (" (1)", "(2)") removed.
pub fn normalize_stem(name_or_path: &str) -> String {
    let file = name_or_path.rsplit(['\\', '/']).next().unwrap_or(name_or_path).trim().to_ascii_lowercase();
    let mut stem = file.strip_suffix(".exe").unwrap_or(&file).trim_end().to_string();
    // "anydesk (1)" / "anydesk(12)"
    if stem.ends_with(')') {
        if let Some(open) = stem.rfind('(') {
            let inner = &stem[open + 1..stem.len() - 1];
            if !inner.is_empty() && inner.len() <= 3 && inner.bytes().all(|b| b.is_ascii_digit()) {
                stem.truncate(open);
                stem = stem.trim_end().to_string();
            }
        }
    }
    stem
}

fn publisher_is(signer: &str, list: &[&str]) -> bool {
    let s = signer.trim().to_ascii_lowercase();
    // Exact legal name, or the name plus a note we add ("… (Store package)").
    !s.is_empty() && list.iter().any(|p| s == *p || s.starts_with(&format!("{p} (")))
}

/// Which remote-control tool this program is, if any. `signer` is the final
/// signing publisher (None while unknown or unsigned).
pub fn match_tool(name_or_path: &str, signer: Option<&str>) -> Option<&'static Tool> {
    let stem = normalize_stem(name_or_path);
    if let Some(signer) = signer {
        if let Some(t) = TOOLS.iter().find(|t| publisher_is(signer, t.publishers)) { return Some(t); }
    }
    if stem.is_empty() { return None; }
    TOOLS.iter().find(|t| {
        let exact = t.stems.iter().any(|s| *s == stem)
            && (!NEEDS_PUBLISHER.contains(&stem.as_str()) || signer.map_or(false, |s| publisher_is(s, t.publishers)));
        exact || t.prefixes.iter().any(|p| stem.starts_with(p))
    })
}

pub fn tool(key: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|t| t.key == key)
}

// ── The session meter ──────────────────────────────────────────────

/// Seconds of traffic judged for a live screen stream.
pub const STREAM_WINDOW_SECS: i64 = 20;
/// Seconds in the window that must carry at least `ACTIVE_SEC_BYTES` sent.
pub const STREAM_MIN_ACTIVE_SECS: usize = 10;
pub const ACTIVE_SEC_BYTES: u64 = 2 * 1024;
/// Average sent over the whole window (a remote tool at rest sends a few
/// hundred bytes of keep-alive every few seconds — ~50× less).
pub const STREAM_MIN_AVG_BPS: u64 = 20 * 1024;
/// Sending clearly outweighs receiving: this computer's screen is the one
/// being watched (a helper *receives* the stream).
pub const STREAM_TX_OVER_RX: f64 = 1.5;
/// A session ends after this long without a stream (or a direct connection).
pub const SESSION_IDLE_END_SECS: f64 = 90.0;
const MAX_PIDS_PER_TOOL: usize = 16;

/// Traffic of one tool (all its processes), per second.
#[derive(Debug, Default)]
struct ToolTraffic {
    /// (unix second, sent, received), oldest first, ≤ window.
    secs:        VecDeque<(i64, u64, u64)>,
    pids:        Vec<u32>,
}

/// What a live stream looked like over the window.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Stream {
    pub avg_tx_bps:  u64,
    pub active_secs: usize,
    pub tx:          u64,
    pub rx:          u64,
}

/// The stream rule, pure: buckets are (second, sent, received).
pub fn judge_stream(buckets: &[(i64, u64, u64)], now_sec: i64) -> Option<Stream> {
    let from = now_sec - STREAM_WINDOW_SECS;
    let (mut tx, mut rx, mut active) = (0u64, 0u64, 0usize);
    for &(_, t, r) in buckets.iter().filter(|(s, _, _)| *s > from && *s <= now_sec) {
        tx = tx.saturating_add(t);
        rx = rx.saturating_add(r);
        if t >= ACTIVE_SEC_BYTES { active += 1; }
    }
    let avg = tx / STREAM_WINDOW_SECS as u64;
    let heavy = tx as f64 >= STREAM_TX_OVER_RX * rx as f64;
    (active >= STREAM_MIN_ACTIVE_SECS && avg >= STREAM_MIN_AVG_BPS && heavy)
        .then_some(Stream { avg_tx_bps: avg, active_secs: active, tx, rx })
}

/// Per-tool byte meter fed by ETW flow deltas. Bounded: one short ring per
/// tool on the fixed list.
#[derive(Debug, Default)]
pub struct SessionMeter {
    tools: HashMap<&'static str, ToolTraffic>,
}

impl SessionMeter {
    pub fn new() -> Self { Self::default() }

    pub fn observe(&mut self, tool: &'static str, pid: u32, tx: u64, rx: u64, now: f64) {
        let sec = now.floor() as i64;
        let t = self.tools.entry(tool).or_default();
        match t.secs.back_mut() {
            Some(b) if b.0 == sec => { b.1 = b.1.saturating_add(tx); b.2 = b.2.saturating_add(rx); }
            _ => t.secs.push_back((sec, tx, rx)),
        }
        while t.secs.front().map_or(false, |b| b.0 <= sec - STREAM_WINDOW_SECS) { t.secs.pop_front(); }
        if !t.pids.contains(&pid) {
            if t.pids.len() >= MAX_PIDS_PER_TOOL { t.pids.remove(0); }
            t.pids.push(pid);
        }
    }

    pub fn stream(&self, tool: &str, now: f64) -> Option<Stream> {
        let t = self.tools.get(tool)?;
        let buckets: Vec<(i64, u64, u64)> = t.secs.iter().copied().collect();
        judge_stream(&buckets, now.floor() as i64)
    }

    /// Tools with any traffic in the window (the only ones worth judging).
    pub fn active_tools(&self, now: f64) -> Vec<&'static str> {
        let from = now.floor() as i64 - STREAM_WINDOW_SECS;
        self.tools.iter().filter(|(_, t)| t.secs.back().map_or(false, |b| b.0 > from)).map(|(k, _)| *k).collect()
    }

    /// Processes of `tool` that carried traffic recently.
    pub fn pids(&self, tool: &str) -> Vec<u32> {
        self.tools.get(tool).map(|t| t.pids.clone()).unwrap_or_default()
    }

    /// Drop tools silent for a whole window.
    pub fn prune(&mut self, now: f64) {
        let from = now.floor() as i64 - STREAM_WINDOW_SECS;
        self.tools.retain(|_, t| t.secs.back().map_or(false, |b| b.0 > from));
    }
}

// ── The gate ───────────────────────────────────────────────────────

/// How a live session was seen.
#[derive(Debug, Clone, PartialEq)]
pub enum Evidence {
    /// This computer's screen is being sent out.
    Stream(Stream),
    /// Someone dialled straight into the tool (address).
    Direct(String),
}

/// Everything the gate needs, gathered by the app.
#[derive(Debug, Clone, Default)]
pub struct GateInput {
    /// When you approved this tool + publisher (the tuning rule's creation).
    pub approved_at: Option<f64>,
    /// The Mark-of-the-Web creation time, when the copy was downloaded.
    pub downloaded_at: Option<f64>,
    /// When this copy (name + publisher + folder) was first seen here.
    pub first_seen: Option<f64>,
}

/// Why the gate passed, in plain words (for the alert detail).
#[derive(Debug, Clone, PartialEq)]
pub enum Gate {
    /// You never said this tool is yours.
    NotApproved,
    /// You approved it, but this copy arrived after that.
    NewCopySinceApproval { arrived: f64, approved: f64 },
    /// Approved and the same copy: quiet.
    Approved,
}

pub fn gate(i: &GateInput) -> Gate {
    let Some(approved) = i.approved_at else { return Gate::NotApproved };
    let arrived = match (i.downloaded_at, i.first_seen) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    };
    match arrived {
        Some(a) if a > approved => Gate::NewCopySinceApproval { arrived: a, approved },
        _ => Gate::Approved,
    }
}

/// The banner's headline, in plain words. `live` = the session is still on.
pub fn banner_text(label: &str, ev: &Evidence, live: bool) -> String {
    if !live {
        return format!(
            "The {} session on this computer has ended. Did you start it? If someone phoned you and asked you to install it, \
             they can come back while {} is running \u{2014} freeze it, and call your bank if you shared anything.",
            label, label);
    }
    let what = match ev {
        Evidence::Stream(_) => format!("{} is sending this computer's screen to someone right now.", label),
        Evidence::Direct(_) => format!("Someone connected straight into this computer through {} right now.", label),
    };
    format!(
        "{} Did you start this? If someone phoned you and asked you to install it, hang up \u{2014} \
         Microsoft, your bank and the police never do this.", what)
}

// ── Session history (data/remote_sessions.json) ────────────────────

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ToolRecord {
    pub first_session: f64,
    pub last_session:  f64,
    #[serde(default)]
    pub sessions:      u32,
}

#[derive(Serialize, Deserialize, Default)]
struct SessionsFile {
    #[serde(default)]
    tools: HashMap<String, ToolRecord>,
}

/// Remote sessions seen on this computer, per tool (bounded by `TOOLS`).
pub struct RemoteSessions {
    path:  PathBuf,
    file:  SessionsFile,
    dirty: bool,
}

impl RemoteSessions {
    pub fn new(data_dir: &Path) -> Self {
        let path = data_dir.join("remote_sessions.json");
        // `read_store`: missing = fresh start; there but unreadable = moved aside.
        let file = match crate::utils::fsx::read_store(&path).ok_or(()) {
            Ok(t) => match serde_json::from_str::<SessionsFile>(&t) {
                Ok(f) => f,
                Err(_) => { crate::utils::fsx::quarantine(&path); SessionsFile::default() }
            },
            Err(_) => SessionsFile::default(),
        };
        let mut s = Self { path, file, dirty: false };
        // Only keys of known tools survive (a hand-edited file stays bounded).
        s.file.tools.retain(|k, _| tool(k).is_some());
        s
    }

    /// Count a session start; true if it is the tool's first here.
    pub fn begin(&mut self, key: &str, now: f64) -> bool {
        if tool(key).is_none() { return false; }
        let first = !self.file.tools.contains_key(key);
        let r = self.file.tools.entry(key.to_string())
            .or_insert(ToolRecord { first_session: now, last_session: now, sessions: 0 });
        r.sessions = r.sessions.saturating_add(1);
        r.last_session = now;
        self.dirty = true;
        first
    }

    pub fn get(&self, key: &str) -> Option<&ToolRecord> { self.file.tools.get(key) }

    /// Every tool with a session here, most recent first.
    pub fn history(&self) -> Vec<(&'static Tool, &ToolRecord)> {
        let mut v: Vec<(&'static Tool, &ToolRecord)> = self.file.tools.iter()
            .filter_map(|(k, r)| tool(k).map(|t| (t, r))).collect();
        v.sort_by(|a, b| b.1.last_session.partial_cmp(&a.1.last_session).unwrap_or(std::cmp::Ordering::Equal));
        v
    }

    pub fn save_if_dirty(&mut self) {
        if !self.dirty { return; }
        if let Ok(t) = serde_json::to_string_pretty(&self.file) {
            if crate::utils::fsx::write_atomic(&self.path, t).is_ok() { self.dirty = false; }
        }
    }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_case_insensitively_with_download_suffixes() {
        assert_eq!(match_tool("AnyDesk.exe", None).map(|t| t.key), Some("anydesk"));
        assert_eq!(match_tool(r"C:\Users\a\Downloads\AnyDesk (1).exe", None).map(|t| t.key), Some("anydesk"));
        assert_eq!(match_tool("ANYDESK(2).EXE", None).map(|t| t.key), Some("anydesk"));
        assert_eq!(match_tool("TeamViewerQS_en-idcjy5k.exe", None).map(|t| t.key), Some("teamviewer"));
        assert_eq!(match_tool("TeamViewer_Service.exe", None).map(|t| t.key), Some("teamviewer"));
        assert_eq!(match_tool("QuickAssist.exe", None).map(|t| t.key), Some("quickassist"));
        assert_eq!(match_tool("ScreenConnect.ClientService.exe", None).map(|t| t.key), Some("screenconnect"));
        assert_eq!(match_tool("ScreenConnect.WindowsClient.exe", None).map(|t| t.key), Some("screenconnect"));
        assert_eq!(match_tool("rustdesk.exe", None).map(|t| t.key), Some("rustdesk"));
        assert_eq!(match_tool("UltraViewer_Desktop.exe", None).map(|t| t.key), Some("ultraviewer"));
        assert_eq!(match_tool("AA_v3.exe", None).map(|t| t.key), Some("ammyy"));
        assert_eq!(match_tool("remoting_host.exe", None).map(|t| t.key), Some("chromeremote"));
        assert_eq!(match_tool("SRService.exe", None).map(|t| t.key), Some("splashtop"));
    }

    #[test]
    fn ordinary_programs_are_not_remote_tools() {
        for n in ["chrome.exe", "Teams.exe", "zoom.exe", "obs64.exe", "anyconnect.exe", "desk.exe",
                  "svchost.exe", "vpnclient.exe", "client.exe", "setup (1).exe", "", "(1).exe", "logmeinx.exe"] {
            assert!(match_tool(n, None).is_none(), "{n} matched");
        }
        // "(123)" style suffixes only; a real name ending in a bracketed word stays whole.
        assert_eq!(normalize_stem("tool (beta).exe"), "tool (beta)");
        assert_eq!(normalize_stem("x (1234).exe"), "x (1234)");
    }

    #[test]
    fn a_renamed_copy_is_caught_by_its_publisher() {
        assert_eq!(match_tool("support_tool.exe", Some("AnyDesk Software GmbH")).map(|t| t.key), Some("anydesk"));
        assert_eq!(match_tool("helper.exe", Some("TeamViewer Germany GmbH")).map(|t| t.key), Some("teamviewer"));
        assert_eq!(match_tool("x.exe", Some("AnyDesk Software GmbH (Store package)")).map(|t| t.key), Some("anydesk"));
        // A lookalike publisher name is not the vendor.
        assert!(match_tool("helper.exe", Some("AnyDesk Software GmbH Fake Ltd")).is_none());
        assert!(match_tool("helper.exe", Some("NotAnyDesk Software GmbH")).is_none());
        assert!(match_tool("helper.exe", Some("Google LLC")).is_none());
    }

    #[test]
    fn a_generic_name_needs_the_vendor_signature() {
        assert!(match_tool("client32.exe", None).is_none());
        assert!(match_tool("client32.exe", Some("Some Game Studio")).is_none());
        assert_eq!(match_tool("client32.exe", Some("NetSupport Ltd")).map(|t| t.key), Some("netsupport"));
    }

    #[test]
    fn keys_are_unique_and_every_tool_can_match() {
        let mut keys: Vec<&str> = TOOLS.iter().map(|t| t.key).collect();
        keys.sort_unstable();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n);
        for t in TOOLS {
            assert!(!t.stems.is_empty() || !t.prefixes.is_empty() || !t.publishers.is_empty(), "{} can never match", t.key);
            for p in t.publishers { assert_eq!(*p, p.to_ascii_lowercase(), "{} publisher not lower-case", t.key); }
        }
    }

    fn secs(now: i64, per_sec: &[(u64, u64)]) -> Vec<(i64, u64, u64)> {
        let n = per_sec.len() as i64;
        per_sec.iter().enumerate().map(|(i, (t, r))| (now - n + 1 + i as i64, *t, *r)).collect()
    }

    #[test]
    fn a_sustained_upload_is_a_stream_and_a_keepalive_is_not() {
        let now = 1_000;
        // 20 s at 60 KB/s sent, 4 KB/s received.
        let live = secs(now, &[(60 * 1024, 4 * 1024); 20]);
        let s = judge_stream(&live, now).expect("screen stream");
        assert!(s.avg_tx_bps >= STREAM_MIN_AVG_BPS && s.active_secs == 20);
        // Idle tool: 300 bytes every second.
        assert!(judge_stream(&secs(now, &[(300, 300); 20]), now).is_none());
        // A burst (one big second) is not a session.
        let mut burst = vec![(0u64, 0u64); 19];
        burst.push((5 * 1024 * 1024, 0));
        assert!(judge_stream(&secs(now, &burst), now).is_none());
        // Watching someone else's screen: receive-heavy.
        assert!(judge_stream(&secs(now, &[(8 * 1024, 200 * 1024); 20]), now).is_none());
        // Stale buckets outside the window don't count.
        assert!(judge_stream(&live, now + 60).is_none());
    }

    #[test]
    fn meter_aggregates_every_process_of_a_tool_and_stays_bounded() {
        let mut m = SessionMeter::new();
        for s in 0..20 {
            let t = 5_000.0 + s as f64;
            // Two processes each carrying half of the stream.
            m.observe("anydesk", 10, 15 * 1024, 1024, t);
            m.observe("anydesk", 11, 15 * 1024, 0, t + 0.5);
        }
        assert!(m.stream("anydesk", 5_019.9).is_some());
        assert_eq!(m.pids("anydesk"), vec![10, 11]);
        assert_eq!(m.active_tools(5_019.9), vec!["anydesk"]);
        for p in 100..200 { m.observe("anydesk", p, 1, 0, 5_020.0); }
        assert!(m.pids("anydesk").len() <= MAX_PIDS_PER_TOOL);
        m.prune(6_000.0);
        assert!(m.active_tools(6_000.0).is_empty());
        assert!(m.stream("anydesk", 6_000.0).is_none());
    }

    #[test]
    fn gate_fires_until_approved_and_again_for_a_newer_copy() {
        // Never approved: always ask.
        assert_eq!(gate(&GateInput::default()), Gate::NotApproved);
        assert_eq!(gate(&GateInput { first_seen: Some(10.0), ..Default::default() }), Gate::NotApproved);
        // Approved after the copy arrived: quiet (IT staff, family helpers).
        let ok = GateInput { approved_at: Some(500.0), downloaded_at: Some(100.0), first_seen: Some(120.0) };
        assert_eq!(gate(&ok), Gate::Approved);
        // Approved, identity unknown: quiet — nothing says the copy is newer.
        assert_eq!(gate(&GateInput { approved_at: Some(500.0), ..Default::default() }), Gate::Approved);
        // A copy downloaded after the approval: ask again.
        let fresh = GateInput { approved_at: Some(500.0), downloaded_at: Some(900.0), first_seen: Some(120.0) };
        assert_eq!(gate(&fresh), Gate::NewCopySinceApproval { arrived: 900.0, approved: 500.0 });
        let moved = GateInput { approved_at: Some(500.0), downloaded_at: None, first_seen: Some(700.0) };
        assert!(matches!(gate(&moved), Gate::NewCopySinceApproval { .. }));
    }

    #[test]
    fn banner_text_is_plain_and_truthful() {
        let s = Evidence::Stream(Stream { avg_tx_bps: 50_000, active_secs: 20, tx: 1_000_000, rx: 10_000 });
        let t = banner_text("AnyDesk", &s, true);
        assert_eq!(t, "AnyDesk is sending this computer's screen to someone right now. Did you start this? If someone \
            phoned you and asked you to install it, hang up \u{2014} Microsoft, your bank and the police never do this.");
        let d = banner_text("TeamViewer", &Evidence::Direct("203.0.113.9".into()), true);
        assert!(d.starts_with("Someone connected straight into this computer through TeamViewer right now."));
        let ended = banner_text("AnyDesk", &s, false);
        assert!(ended.starts_with("The AnyDesk session on this computer has ended."), "{ended}");
        assert!(!ended.contains("right now"), "an ended session must not read as live");
    }

    /// §0.3 survey: `TS_SURVEY=<tsv of path \t signer>` — which programs on
    /// this machine the real matcher calls a remote-control tool.
    #[test]
    #[ignore]
    fn live_survey_prints() {
        let Ok(p) = std::env::var("TS_SURVEY") else { return };
        let text = std::fs::read_to_string(p.trim()).unwrap_or_default();
        let (mut n, mut hits) = (0, 0);
        for line in text.lines() {
            let line = line.trim_start_matches('\u{feff}');
            let (path, signer) = line.split_once('\t').unwrap_or((line, ""));
            if path.trim().is_empty() { continue; }
            n += 1;
            let signer = signer.trim();
            if let Some(t) = match_tool(path, (!signer.is_empty()).then_some(signer)) {
                hits += 1;
                println!("MATCH {:<14} {} [{}]", t.key, path, signer);
            }
        }
        println!("{} programs surveyed, {} matched", n, hits);
    }

    #[test]
    fn session_history_counts_and_persists_only_known_tools() {
        let dir = std::env::temp_dir().join(format!("ts_remote_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::remove_file(dir.join("remote_sessions.json"));
        let mut s = RemoteSessions::new(&dir);
        assert!(s.begin("anydesk", 100.0));
        assert!(!s.begin("anydesk", 200.0));
        assert!(!s.begin("not-a-tool", 200.0));
        s.save_if_dirty();
        let s2 = RemoteSessions::new(&dir);
        let r = s2.get("anydesk").unwrap();
        assert_eq!((r.first_session, r.last_session, r.sessions), (100.0, 200.0, 2));
        assert!(s2.get("not-a-tool").is_none());
        assert_eq!(s2.history().len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
