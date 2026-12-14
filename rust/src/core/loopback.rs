//! Loopback sentinel — who talks to a browser's debugging port
//! (INTELLIGENCE_BATCH2_PLAN D4, ATT&CK T1539 "Steal Web Session Cookie").
//!
//! Local (loopback) connections were classified FRIEND and skipped by every
//! detector: they never leave the machine. But since Chrome encrypted its
//! cookies with app-bound keys (2024), cookie stealers stopped decrypting the
//! cookie file and started *asking the browser*: they launch it with
//! `--remote-debugging-port` and connect to that port over loopback to pull
//! every logged-in session out through the DevTools protocol.
//!
//! A normal browser never accepts local TCP connections, so the pattern is
//! visible from the connection table alone — no command-line reading needed:
//! a loopback connection appears as two rows, the **browser's side** (marked
//! *inbound*: it accepted the connection on its debug port) and the
//! **client's side** (dialling that port). Pairing them names both programs.
//!
//! - automation tools (chromedriver, Playwright/Puppeteer via node, Selenium
//!   via python, IDE debuggers) are a quiet note — developers do this on
//!   purpose;
//! - anything else is loud: a program reaching into your browser's sessions;
//! - each (client, browser port) pair reports once per session.

use std::collections::{HashMap, HashSet};

/// Browsers whose debugging port is worth guarding. (WebView2 hosts debug
/// their own embedded pages routinely; left out to stay calm.)
pub const BROWSERS: &[&str] = &[
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "opera_gx.exe", "vivaldi.exe",
    "chromium.exe", "arc.exe", "librewolf.exe", "waterfox.exe", "floorp.exe", "zen.exe", "firefox-esr.exe",
];

/// Browser-automation and debugging tools: expected to use the port — when
/// signed (stealers ship their own unsigned node / python builds).
const AUTOMATION: &[&str] = &[
    "chromedriver.exe", "msedgedriver.exe", "geckodriver.exe", "node.exe", "python.exe", "pythonw.exe",
    "code.exe", "devenv.exe", "playwright.exe", "deno.exe", "bun.exe", "java.exe", "javaw.exe",
    "dotnet.exe",
];

/// Language runtimes: dev tools run them, and so do cookie stealers (signed
/// official builds included). One counts as automation only when an IDE or
/// a browser driver started it.
const RUNTIMES: &[&str] = &[
    "node.exe", "python.exe", "pythonw.exe", "deno.exe", "bun.exe", "java.exe", "javaw.exe", "dotnet.exe",
];

/// What starts automation on purpose: IDEs and browser drivers.
const DEV_HOSTS: &[&str] = &[
    "code.exe", "cursor.exe", "windsurf.exe", "devenv.exe", "idea64.exe", "pycharm64.exe", "webstorm64.exe",
    "rider64.exe", "zed.exe", "chromedriver.exe", "msedgedriver.exe", "geckodriver.exe", "playwright.exe",
];

pub fn is_browser(name: &str) -> bool {
    BROWSERS.contains(&name.trim().to_ascii_lowercase().as_str())
}

pub fn is_automation(name: &str) -> bool {
    AUTOMATION.contains(&name.trim().to_ascii_lowercase().as_str())
}

/// One side of a loopback connection, as the app knows it.
#[derive(Debug, Clone)]
pub struct Side<'a> {
    pub pid:         u32,
    pub name:        &'a str,
    pub local_port:  u16,
    pub remote_port: u16,
    pub inbound:     bool,
    pub signed:      Option<bool>,
    /// Ancestor names (the client may be the browser's own child).
    pub chain:       &'a [String],
}

#[derive(Debug, Clone, PartialEq)]
pub struct LoopbackFinding {
    pub severity:     u8,
    pub loud:         bool,
    pub client_pid:   u32,
    pub client:       String,
    pub browser:      String,
    pub port:         u16,
    pub detail:       String,
}

#[derive(Default)]
pub struct LoopbackSentinel {
    /// Browser debug ports seen accepting local connections: port → (pid, name).
    ports:    HashMap<u16, (u32, String)>,
    reported: HashSet<(String, u16)>,
}

impl LoopbackSentinel {
    pub fn new() -> Self { Self::default() }

    /// Ports a browser has been seen serving locally (for the UI).
    pub fn debug_ports(&self) -> Vec<(u16, String)> {
        let mut v: Vec<(u16, String)> = self.ports.iter().map(|(p, (_, n))| (*p, n.clone())).collect();
        v.sort();
        v
    }

    /// A browser accepted a local connection on `side.local_port`: remember it
    /// as a debugging port. Returns true the first time the port is seen.
    pub fn browser_serving(&mut self, side: &Side) -> bool {
        if !side.inbound || !is_browser(side.name) { return false; }
        if self.ports.len() > 64 { self.ports.clear(); }
        self.ports.insert(side.local_port, (side.pid, side.name.to_string())).is_none()
    }

    /// Browser port a client side is dialling, if any.
    pub fn target_of(&self, client: &Side) -> Option<(u32, String)> {
        if client.inbound { return None; }
        self.ports.get(&client.remote_port).cloned()
    }

    /// Judge a client dialling a browser's debugging port.
    pub fn judge(&mut self, client: &Side, browser_pid: u32, browser: &str, port: u16) -> Option<LoopbackFinding> {
        let c = client.name.trim().to_ascii_lowercase();
        if c.is_empty() || client.pid == browser_pid || client.pid <= 4 { return None; }
        if is_browser(&c) || crate::core::process_resolver::is_placeholder_name(&c) { return None; }
        let child_of_browser = client.chain.iter().any(|a| a.eq_ignore_ascii_case(browser));
        if !self.reported.insert((c.clone(), port)) { return None; }
        let runtime = RUNTIMES.contains(&c.as_str());
        let dev_parent = client.chain.iter().any(|a| DEV_HOSTS.contains(&a.trim().to_ascii_lowercase().as_str()));
        let tool = is_automation(&c) && client.signed != Some(false) && (!runtime || dev_parent);
        let (severity, loud, why) = if tool || child_of_browser {
            (40, false, "browser automation and debugging tools do this on purpose")
        } else if client.signed == Some(false) {
            (90, true, "an unsigned program reaching into your browser's logged-in sessions is how cookie stealers work")
        } else {
            (80, true, "this is how cookie stealers read your logged-in sessions without touching the cookie file")
        };
        let detail = format!(
            "BROWSER-DEBUG: {} (pid {}) is connected to {}'s remote-debugging port {} \u{2014} {}",
            client.name, client.pid, browser, port, why);
        Some(LoopbackFinding { severity, loud, client_pid: client.pid, client: client.name.to_string(),
                               browser: browser.to_string(), port, detail })
    }

    /// Forget a browser's ports when it exits (pid gone).
    pub fn forget_pid(&mut self, pid: u32) { self.ports.retain(|_, (p, _)| *p != pid); }
}

// ── Tests ──────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn side<'a>(pid: u32, name: &'a str, lp: u16, rp: u16, inbound: bool, signed: Option<bool>, chain: &'a [String]) -> Side<'a> {
        Side { pid, name, local_port: lp, remote_port: rp, inbound, signed, chain }
    }

    #[test]
    fn a_stranger_on_the_debug_port_is_loud_and_tools_are_quiet() {
        let mut s = LoopbackSentinel::new();
        let none: Vec<String> = Vec::new();
        // Chrome's side: accepted on 9222 from ephemeral 50123.
        assert!(s.browser_serving(&side(100, "chrome.exe", 9222, 50123, true, Some(true), &none)));
        assert!(!s.browser_serving(&side(100, "chrome.exe", 9222, 50124, true, Some(true), &none)), "known port");
        assert!(!s.browser_serving(&side(7, "evil.exe", 9999, 1, true, None, &none)), "only browsers");
        // An unsigned "node.exe" is no dev tool.
        let fake_node = side(400, "node.exe", 50400, 9222, false, Some(false), &none);
        assert!(s.judge(&fake_node, 100, "chrome.exe", 9222).unwrap().loud);
        let thief = side(200, "stealer.exe", 50123, 9222, false, Some(false), &none);
        let (bpid, bname) = s.target_of(&thief).unwrap();
        let f = s.judge(&thief, bpid, &bname, 9222).unwrap();
        assert!(f.loud && f.severity == 90 && f.detail.contains("remote-debugging port 9222"));
        assert!(s.judge(&thief, bpid, &bname, 9222).is_none(), "once per client + port");
        let dev = side(300, "chromedriver.exe", 50200, 9222, false, Some(true), &none);
        let f = s.judge(&dev, bpid, &bname, 9222).unwrap();
        assert!(!f.loud && f.severity == 40);
        // A signed python / node is a dev tool only when a dev tool started it:
        // the official signed builds run cookie stealers too.
        let lone = side(310, "python.exe", 50310, 9222, false, Some(true), &none);
        assert!(s.judge(&lone, bpid, &bname, 9222).unwrap().loud, "signed python on its own is loud");
        let ide = vec!["Code.exe".to_string()];
        let from_ide = side(311, "node.exe", 50311, 9222, false, Some(true), &ide);
        // (A fresh sentinel: node.exe on 9222 was already reported above, once per client + port.)
        assert!(!LoopbackSentinel::new().judge(&from_ide, bpid, &bname, 9222).unwrap().loud, "node started by VS Code");
        let chain = vec!["chrome.exe".to_string()];
        let child = side(301, "helper.exe", 50300, 9222, false, Some(true), &chain);
        assert!(!s.judge(&child, bpid, &bname, 9222).unwrap().loud, "the browser's own child");
        assert!(s.judge(&side(100, "chrome.exe", 1, 9222, false, None, &none), 100, "chrome.exe", 9222).is_none());
        assert!(s.target_of(&side(5, "x.exe", 1, 1234, false, None, &none)).is_none(), "not a browser port");
        s.forget_pid(100);
        assert!(s.debug_ports().is_empty());
    }
}
