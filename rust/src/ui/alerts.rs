//! Alert panel — scrolling list of timestamped, color-coded alerts.

use eframe::egui;

use crate::core::field_guide;
use crate::core::models::Classification;
use crate::ui::theme;

const MAX_ALERTS: usize = 500;

// ── AlertAction ─────────────────────────────────────────────────────

/// Actions emitted from the alert panel's context menus and buttons.
/// Collected by the caller (app.rs) each frame and applied after rendering.
pub enum AlertAction {
    ClearAll,
    /// Remove one alert by its stable id (not its row index — the list
    /// shifts as new alerts arrive and old ones are evicted, so an index
    /// captured when the menu opened could delete a different alert).
    ClearEntry(u64),
    CopyMessage(String),
    CopyIp(String),
    MarkFriend(String),
    MarkFoe(String),
    /// Switch the live-connection table search to this process name.
    FilterProcess(String),
    /// Open the Field Guide at this entry id.
    Explain(&'static str),
}

/// The Field Guide entry that explains an alert: the detection its wording
/// names, or else its level (FOE, WARN, INFO…) — so every alert has one.
fn guide_for(message: &str, tag: AlertTag) -> &'static str {
    field_guide::for_message(message).map(|e| e.id).unwrap_or(match tag {
        AlertTag::Friend   => "friend",
        AlertTag::Foe      => "foe",
        AlertTag::Info     => "alert-info",
        AlertTag::Warn     => "alert-warn",
        AlertTag::Honeypot => "alert-hpot",
        AlertTag::Policy   => "alert-policy",
    })
}

// ── IP / process name extraction helpers ────────────────────────────

/// Extract the first IPv4 address from an alert message string.
fn extract_ipv4(msg: &str) -> Option<String> {
    let bytes = msg.as_bytes();
    let n = bytes.len();
    let mut i = 0;
    while i < n {
        if !bytes[i].is_ascii_digit() { i += 1; continue; }
        let mut j = i;
        let mut dots = 0u32;
        let mut valid = true;
        loop {
            let start = j;
            while j < n && bytes[j].is_ascii_digit() { j += 1; }
            if j == start || j - start > 3 { valid = false; break; }
            if msg[start..j].parse::<u8>().is_err() { valid = false; break; }
            dots += 1;
            if dots == 4 { break; }
            if j >= n || bytes[j] != b'.' { valid = false; break; }
            j += 1;
        }
        if valid && dots == 4 {
            return Some(msg[i..j].to_string());
        }
        i += 1;
    }
    None
}

/// Extract the first `*.exe` process name from an alert message.
fn extract_exe_name(msg: &str) -> Option<String> {
    let lower = msg.to_lowercase();
    let end = lower.find(".exe")?;
    let head = &lower[..end];
    // A browser's duplicate-download suffix belongs to the name:
    // "AnyDesk (1).exe" is the program, not "(1).exe".
    let core_end = dup_suffix_start(head).unwrap_or(head.len());
    // Past the last character that can't be in a name. That character may be
    // several bytes long ("™", a full-width bracket, a no-break space):
    // `+ 1` landed inside it and the slice below panicked — a program could
    // crash the alert list just by its name.
    let start = head[..core_end]
        .char_indices().rev()
        .find(|(_, c)| !c.is_alphanumeric() && *c != '_' && *c != '-' && *c != '.')
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    if start >= core_end {
        return None; // no name before ".exe" (e.g. "(1).exe", "x (beta).exe")
    }
    Some(lower[start..end + 4].to_string())
}

/// Where a trailing " (n)" / "(n)" (n = 1–3 digits) starts in `head`.
fn dup_suffix_start(head: &str) -> Option<usize> {
    let body = head.strip_suffix(')')?;
    let open = body.rfind('(')?;
    let digits = &body[open + 1..];
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|b| b.is_ascii_digit()) { return None; }
    Some(if head[..open].ends_with(' ') { open - 1 } else { open })
}

// ── AlertEntry ─────────────────────────────────────────────────────

#[derive(Debug, Clone)]
pub struct AlertEntry {
    /// Stable identity for per-row actions.
    pub id:        u64,
    pub timestamp: String,
    pub message:   String,
    pub tag:       AlertTag,
    /// IPv4 / process name parsed from the message once, at push time (the
    /// panel used to re-parse every visible row on every frame).
    pub ip:        Option<String>,
    pub exe:       Option<String>,
    /// Field Guide entry explaining this alert (resolved once, at push time).
    pub guide:     &'static str,
    /// Raised by a detection (the threat path), not a status or setup note.
    pub threat:    bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlertTag {
    Friend,
    Foe,
    Info,
    Warn,
    Honeypot,
    Policy,
}

impl AlertTag {
    pub fn color(self) -> egui::Color32 {
        match self {
            Self::Friend   => theme::COLOR_FRIEND,
            Self::Foe      => theme::COLOR_FOE,
            Self::Info     => theme::COLOR_TEXT,
            Self::Warn     => egui::Color32::from_rgb(255, 220, 100),
            Self::Honeypot => egui::Color32::from_rgb(255, 140, 200),
            Self::Policy   => egui::Color32::from_rgb(180, 200, 255),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Friend   => "FRIEND",
            Self::Foe      => "FOE",
            Self::Info     => "INFO",
            Self::Warn     => "WARN",
            Self::Honeypot => "HPOT",
            Self::Policy   => "POLICY",
        }
    }
}

impl From<Classification> for AlertTag {
    fn from(cls: Classification) -> Self {
        match cls {
            Classification::Friend  => AlertTag::Friend,
            Classification::Foe     => AlertTag::Foe,
            Classification::Unknown => AlertTag::Info,
        }
    }
}

// ── AlertPanel ─────────────────────────────────────────────────────

pub struct AlertPanel {
    entries:     Vec<AlertEntry>,
    auto_scroll: bool,
    next_id:     u64,
}

impl AlertPanel {
    pub fn new() -> Self {
        Self {
            entries:     Vec::new(),
            auto_scroll: true,
            next_id:     0,
        }
    }

    /// Add a status / setup alert (never counts toward the risk posture).
    pub fn push(&mut self, message: impl Into<String>, tag: AlertTag) {
        self.push_entry(message.into(), tag, false);
    }

    /// Add an alert raised by a detection.
    pub fn push_threat(&mut self, message: impl Into<String>, tag: AlertTag) {
        self.push_entry(message.into(), tag, true);
    }

    /// Threat alerts still in the list that need a look: raised by a
    /// detection and not merely informational. This — not the raw count —
    /// drives ELEVATED RISK: setup notes ("WFP driver not loaded", "GeoIP
    /// loaded") are not evidence of risk and must not hold the status yellow.
    pub fn threat_count(&self) -> usize {
        self.entries.iter()
            .filter(|e| e.threat && !matches!(e.tag, AlertTag::Info | AlertTag::Friend))
            .count()
    }

    fn push_entry(&mut self, message: String, tag: AlertTag, threat: bool) {
        let now = chrono::Local::now();
        let id = self.next_id;
        self.next_id += 1;
        self.entries.push(AlertEntry {
            id,
            timestamp: now.format("%H:%M:%S").to_string(),
            ip:        extract_ipv4(&message),
            exe:       extract_exe_name(&message),
            guide:     guide_for(&message, tag),
            threat,
            message,
            tag,
        });
        if self.entries.len() > MAX_ALERTS {
            self.entries.drain(0..self.entries.len() - MAX_ALERTS);
        }
    }

    /// Push a classification-tagged alert.
    #[allow(dead_code)] // public API — convenience over push() + AlertTag::from
    pub fn push_classified(&mut self, message: impl Into<String>, cls: Classification) {
        self.push(message, AlertTag::from(cls));
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    pub fn count(&self) -> usize {
        self.entries.len()
    }

    /// All alerts, oldest first.
    pub fn entries(&self) -> &[AlertEntry] { &self.entries }

    /// Changes whenever an alert is added or edited (for caches keyed on the list).
    pub fn next_id(&self) -> u64 { self.next_id }

    /// The id of the newest alert.
    pub fn last_id(&self) -> Option<u64> { self.entries.last().map(|e| e.id) }

    /// Re-word one alert in place (a repeat count on it). False if it has
    /// been evicted or removed.
    pub fn set_message(&mut self, id: u64, message: String) -> bool {
        let Some(e) = self.entries.iter_mut().find(|e| e.id == id) else { return false };
        e.message = message;
        self.next_id += 1; // caches keyed on next_id see the change
        true
    }

    /// Remove a single entry by its stable id (no-op if already evicted).
    pub fn remove_entry(&mut self, id: u64) {
        self.entries.retain(|e| e.id != id);
    }

    /// Render the alert panel and return any user-triggered actions.
    ///
    /// The caller is responsible for applying the returned actions
    /// (marking IPs, clearing entries, etc.) after this method returns.
    pub fn show(&mut self, ui: &mut egui::Ui) -> Vec<AlertAction> {
        let mut pending: Vec<AlertAction> = Vec::new();

        // ── Auto-scroll toggle + copy-all strip ───────────────────
        ui.horizontal(|ui| {
            let scroll_label = if self.auto_scroll { "AUTO-SCROLL: ON" } else { "AUTO-SCROLL: OFF" };
            let scroll_color = if self.auto_scroll { theme::P_PHOSPHOR } else { theme::COLOR_TEXT_DIM };
            if ui.add(egui::Button::new(
                egui::RichText::new(scroll_label)
                    .color(scroll_color).monospace().size(theme::FS_XS),
            ).fill(egui::Color32::from_rgb(10, 10, 8))
            .stroke(egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(40, 38, 28))))
            .clicked() {
                self.auto_scroll = !self.auto_scroll;
            }
        });
        ui.separator();

        // ── Scrollable entry list ─────────────────────────────────
        let scroll = egui::ScrollArea::vertical()
            .id_source("alerts_scroll")
            .auto_shrink([false, false])
            .stick_to_bottom(self.auto_scroll);

        // Virtualized: only the visible rows are laid out (the list holds up
        // to 500 alerts and every row used to be rebuilt — IP/exe parsing,
        // clones, labels — on every frame).
        const ROW_H: f32 = 17.0;
        let n_rows = self.entries.len();
        scroll.show_rows(ui, ROW_H, n_rows, |ui, range| {
            for i in range {
                let entry = &self.entries[i];
                let entry_id = entry.id;
                let ip   = entry.ip.clone();
                let proc = entry.exe.clone();
                let msg_clone  = entry.message.clone();
                let tag_color  = entry.tag.color();
                let ts_clone   = entry.timestamp.clone();
                let tag_label  = entry.tag.label();
                let guide      = field_guide::get(entry.guide);

                // Keyed by the alert's stable id so an open context menu stays
                // bound to its alert while the list shifts.
                ui.push_id(entry_id, |ui| {

                // Render the row at a fixed height (show_rows needs uniform rows);
                // long messages elide instead of widening the row.
                let row = ui.allocate_ui_with_layout(
                    egui::vec2(ui.available_width(), ROW_H),
                    egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(&ts_clone)
                            .color(theme::COLOR_TEXT_DIM)
                            .monospace().size(theme::FS_SM)
                    );
                    // Hover: the full message, then what it means in plain words.
                    let explain = |ui: &mut egui::Ui| {
                        ui.set_max_width(460.0);
                        ui.label(egui::RichText::new(&msg_clone).monospace().size(theme::FS_SM).color(theme::COLOR_TEXT));
                        if let Some(g) = guide {
                            ui.separator();
                            ui.label(egui::RichText::new(crate::ui::field_guide::hover_text(g))
                                .monospace().size(theme::FS_XS).color(theme::COLOR_TEXT_DIM));
                        }
                    };
                    ui.label(
                        egui::RichText::new(format!("[{}]", tag_label))
                            .color(tag_color)
                            .monospace().size(theme::FS_SM)
                    ).on_hover_ui(explain);
                    ui.add(egui::Label::new(
                        egui::RichText::new(&msg_clone)
                            .color(theme::COLOR_TEXT)
                            .monospace().size(theme::FS_SM)
                    ).truncate()).on_hover_ui(explain);
                });

                // Right-click context menu on the entire row
                row.response.context_menu(|ui| {
                    // Header shows truncated message
                    let preview: String = msg_clone.chars().take(52).collect();
                    ui.label(
                        egui::RichText::new(if msg_clone.len() > 52 {
                            format!("{}…", preview)
                        } else {
                            msg_clone.clone()
                        })
                        .color(theme::COLOR_TEXT_DIM).monospace().size(theme::FS_XS).strong(),
                    );
                    ui.separator();

                    if let Some(g) = guide {
                        if ui.button(format!("\u{1F4D6} Explain: {}", g.term)).clicked() {
                            pending.push(AlertAction::Explain(g.id));
                            ui.close_menu();
                        }
                    }
                    if let Some(pe) = proc.as_deref().and_then(field_guide::for_process) {
                        if ui.button(format!("\u{1F4D6} About {}: {}", proc.as_deref().unwrap_or(""), pe.name))
                            .on_hover_text(pe.plain).clicked() {
                            pending.push(AlertAction::Explain(pe.id));
                            ui.close_menu();
                        }
                    }
                    if ui.button("\u{1F4CB} Copy message").clicked() {
                        pending.push(AlertAction::CopyMessage(msg_clone.clone()));
                        ui.close_menu();
                    }

                    if let Some(ref ip_str) = ip {
                        ui.separator();
                        if ui.button(format!("\u{1F4CB} Copy IP: {}", ip_str)).clicked() {
                            pending.push(AlertAction::CopyIp(ip_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("\u{2714} Mark IP FRIEND").clicked() {
                            pending.push(AlertAction::MarkFriend(ip_str.clone()));
                            ui.close_menu();
                        }
                        if ui.button("\u{2716} Mark IP FOE").clicked() {
                            pending.push(AlertAction::MarkFoe(ip_str.clone()));
                            ui.close_menu();
                        }
                    }

                    if let Some(ref pname) = proc {
                        ui.separator();
                        if ui.button(format!("\u{1F50D} Find in live table: {}", pname)).clicked() {
                            pending.push(AlertAction::FilterProcess(pname.clone()));
                            ui.close_menu();
                        }
                    }

                    ui.separator();
                    if ui.button("\u{00D7} Clear this alert").clicked() {
                        pending.push(AlertAction::ClearEntry(entry_id));
                        ui.close_menu();
                    }
                    if ui.button("\u{1F5D1} Clear ALL alerts").clicked() {
                        pending.push(AlertAction::ClearAll);
                        ui.close_menu();
                    }
                });

                }); // end push_id
            }
        });

        pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multi_byte_symbol_before_the_name_does_not_panic() {
        // The character before the name can be several bytes long.
        assert_eq!(extract_exe_name("evil\u{A0}tool.exe \u{2192} 1.2.3.4:443").as_deref(), Some("tool.exe"));
        assert_eq!(extract_exe_name("x\u{2122}.exe \u{2192} 1.2.3.4:443"), None);
        assert_eq!(extract_exe_name("\u{8D44}\u{6599}\u{FF08}1\u{FF09}.exe went online"), None);
        assert_eq!(extract_exe_name("chrome.exe \u{2192} 1.2.3.4:443").as_deref(), Some("chrome.exe"));
    }

    #[test]
    fn clear_entry_targets_the_same_alert_after_eviction() {
        let mut p = AlertPanel::new();
        for i in 0..MAX_ALERTS { p.push(format!("alert {}", i), AlertTag::Info); }
        let target = p.entries[10].id;
        let target_msg = p.entries[10].message.clone();
        // New alerts evict from the front, shifting every index.
        for i in 0..5 { p.push(format!("new {} from 10.0.0.5 via svc.exe", i), AlertTag::Warn); }
        p.remove_entry(target);
        assert!(p.entries.iter().all(|e| e.message != target_msg), "the chosen alert is removed");
        assert_eq!(p.count(), MAX_ALERTS - 1, "and only that one");
        let last = p.entries.last().unwrap();
        assert_eq!(last.ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(last.exe.as_deref(), Some("svc.exe"));
    }

    #[test]
    fn program_names_keep_their_download_copy_suffix() {
        assert_eq!(extract_exe_name("[T1219] REMOTE-CONTROL: AnyDesk (1).exe is sending").as_deref(), Some("anydesk (1).exe"));
        assert_eq!(extract_exe_name("x: AnyDesk(2).exe").as_deref(), Some("anydesk(2).exe"));
        assert_eq!(extract_exe_name("evil.exe \u{2192} 5.6.7.8").as_deref(), Some("evil.exe"));
        assert_eq!(extract_exe_name("tool (beta).exe ran"), None, "only digit suffixes are copies; no garbage \".exe\" name");
        assert_eq!(extract_exe_name("a (1).exe").as_deref(), Some("a (1).exe"));
        assert_eq!(extract_exe_name("(1).exe"), None);
        assert_eq!(extract_exe_name("no program here"), None);
    }

    #[test]
    fn only_threat_alerts_count_toward_risk() {
        let mut p = AlertPanel::new();
        p.push("GeoIP database loaded", AlertTag::Info);
        p.push("WFP kernel driver not loaded \u{2014} using poll + RST enforcement", AlertTag::Warn);
        assert_eq!(p.threat_count(), 0, "setup notes are not risk");
        p.push_threat("DECEPTION ARMED \u{2014} 5/6 honeyport(s) listening", AlertTag::Info);
        assert_eq!(p.threat_count(), 0, "informational threat-path notes are not risk");
        p.push_threat("[T1071] DIRECT-IP: x.exe \u{2192} 1.2.3.4:443", AlertTag::Warn);
        p.push_threat("evil.exe \u{2192} 5.6.7.8:443 (blocklist: firehol)", AlertTag::Foe);
        assert_eq!(p.threat_count(), 2);
        let id = p.entries.last().unwrap().id;
        p.remove_entry(id);
        assert_eq!(p.threat_count(), 1, "clearing a reviewed alert lowers it");
    }

    #[test]
    fn every_alert_gets_an_explanation() {
        let mut p = AlertPanel::new();
        p.push("[T1552] CANARY: pwsh.exe (pid 4) looked up x.internal", AlertTag::Foe);
        p.push("ThoughtSlayer initialized", AlertTag::Info);
        p.push("chrome.exe \u{2192} 1.2.3.4:443", AlertTag::Foe);
        p.push("something odd happened", AlertTag::Warn);
        let ids: Vec<&str> = p.entries.iter().map(|e| e.guide).collect();
        assert_eq!(ids, vec!["canary", "alert-info", "foe", "alert-warn"]);
        assert!(ids.iter().all(|id| field_guide::get(id).is_some()));
    }
}
