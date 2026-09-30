//! Connection table — egui rendering of active connections.
//!
//! Renders a scrollable, sortable table of ConnectionRecords with
//! classification-coloured rows and right-click context menu.

use std::collections::{HashSet, HashMap, VecDeque};

use eframe::egui;

use crate::core::models::{Classification, ConnectionKey, ConnectionRecord};
use crate::ui::grid::{self, DataGrid, GridColumn, RowCtx};
use crate::ui::icons::{self, ProgramIcons};
use crate::ui::theme;
use crate::utils::net::format_duration;

// ── Column definitions ─────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Status,
    Process,
    RemoteAddr,
    RemotePort,
    LocalAddr,
    LocalPort,
    State,
    Geo,
    Org,
    Duration,
    PID,
    Spark,
}

impl Column {
    pub fn label(self) -> &'static str {
        match self {
            Self::Status     => "Status",
            Self::Process    => "Process",
            Self::RemoteAddr => "Remote Address",
            Self::RemotePort => "R.Port",
            Self::LocalAddr  => "Local Address",
            Self::LocalPort  => "L.Port",
            Self::State      => "State",
            Self::Geo        => "Country",
            Self::Org        => "Org / ASN",
            Self::Duration   => "Duration",
            Self::PID        => "PID",
            Self::Spark      => "Activity",
        }
    }

    /// Header tooltip — the Field Guide's plain sentence for the column's
    /// term, so the table and the GUIDE tab never explain things differently.
    pub fn tooltip(self) -> &'static str {
        let guide = |id: &str, fallback: &'static str| {
            crate::core::field_guide::get(id).map(|e| e.plain).unwrap_or(fallback)
        };
        match self {
            Self::Status     => guide("verdict", "Connection classification: FRIEND, FOE, or UNKNOWN"),
            Self::Process    => guide("process", "Process name that owns this connection"),
            Self::RemoteAddr => guide("ip-address", "Remote IP address of the connection"),
            Self::RemotePort => guide("port", "Remote port number"),
            Self::LocalAddr  => guide("ip-address", "Local IP address bound to this connection"),
            Self::LocalPort  => guide("port", "Local port number"),
            Self::State      => guide("state", "TCP connection state (ESTABLISHED, TIME_WAIT, etc.)"),
            Self::Geo        => guide("geo", "Geographic location from GeoIP database"),
            Self::Org        => guide("asn", "Autonomous System / organization that owns the remote IP"),
            Self::Duration   => "How long this connection has been open",
            Self::PID        => guide("process", "Process ID of the owning process"),
            Self::Spark      => "How often this program opened connections over the last 2 minutes (10 s buckets)",
        }
    }

    pub fn all() -> &'static [Column] {
        &[
            Column::Status, Column::Process, Column::RemoteAddr,
            Column::RemotePort, Column::LocalAddr, Column::LocalPort,
            Column::State, Column::Geo, Column::Org,
            Column::Duration, Column::PID, Column::Spark,
        ]
    }
}

// ── Sort state ─────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy)]
pub struct SortState {
    pub column:    Column,
    pub ascending: bool,
}

impl Default for SortState {
    fn default() -> Self {
        Self { column: Column::Status, ascending: true }
    }
}

// ── Context menu action ────────────────────────────────────────────

#[derive(Debug, Clone)]
pub enum TableAction {
    MarkFriend(String),       // remote_ip
    MarkFoe(String),
    MarkUnknown(String),
    KickConnection(ConnectionKey),
    BlockIP(String),
    UnblockIP(String),
    KickAndBlock(ConnectionKey),
    ResolveGeo(String),
    CopyIP(String),
    CheckHoneypot(String),
    /// Open the floating inspect window (ip, process) next to the pointer.
    Inspect(String, String),
    /// Zero-Trust: add this destination to the process's allowlist
    /// (process, ip, remote port).
    ZtAllow(String, String, u16),
    /// Open the Field Guide at this entry id.
    Explain(&'static str),
    /// FREEZE the program (pid, name, path) — suspend + network jail.
    Freeze(u32, String, String),
    /// THAW a frozen program (pid).
    Thaw(u32),
    /// A4: write an offline case file about this program (name).
    CaseFile(String),
    /// Zero-Trust: create (or extend) a MONITOR policy for this program from
    /// the destinations it has used — the program header's shortcut to
    /// POLICY → "Create policy".
    ZtLearn(String),
    /// U7: show only this program on the map (name).
    ShowOnMap(String),
}

// ── Filter state ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    All,
    FriendsOnly,
    FoesOnly,
    UnknownOnly,
    IntelHits,
    PolicyViolations,
    /// UNKNOWN that the evidence fully explains (INTELLIGENCE_BATCH2 C2).
    Routine,
    /// UNKNOWN conversations the evidence does NOT explain — the ones worth a look.
    Unexplained,
}

impl FilterMode {
    pub fn label(self) -> &'static str {
        match self {
            Self::All              => "ALL",
            Self::FriendsOnly      => "FRIENDS",
            Self::FoesOnly         => "FOES",
            Self::UnknownOnly      => "UNKNOWN",
            Self::IntelHits        => "INTEL HITS",
            Self::PolicyViolations => "POLICY VIOL.",
            Self::Routine          => "ROUTINE",
            Self::Unexplained      => "UNEXPLAINED",
        }
    }

    pub fn matches(self, rec: &ConnectionRecord) -> bool {
        use crate::core::models::Classification;
        match self {
            Self::All              => true,
            Self::FriendsOnly      => rec.classification == Classification::Friend,
            Self::FoesOnly         => rec.classification == Classification::Foe,
            Self::UnknownOnly      => rec.classification == Classification::Unknown,
            Self::IntelHits        => rec.intel_hit,
            Self::PolicyViolations => rec.policy_violation,
            Self::Routine          => rec.classification == Classification::Unknown && rec.evidence.routine,
            Self::Unexplained      => attention_rank(rec) == 1,
        }
    }

    /// Stable string tag for serialization (distinct from the display label).
    pub fn to_tag(self) -> &'static str {
        match self {
            Self::All              => "all",
            Self::FriendsOnly      => "friends",
            Self::FoesOnly         => "foes",
            Self::UnknownOnly      => "unknown",
            Self::IntelHits        => "intel",
            Self::PolicyViolations => "policy",
            Self::Routine          => "routine",
            Self::Unexplained      => "unexplained",
        }
    }

    /// Parse a tag produced by `to_tag`; unknown tags fall back to `All`.
    pub fn from_tag(tag: &str) -> Self {
        match tag {
            "friends" => Self::FriendsOnly,
            "foes"    => Self::FoesOnly,
            "unknown" => Self::UnknownOnly,
            "intel"   => Self::IntelHits,
            "policy"  => Self::PolicyViolations,
            "routine" => Self::Routine,
            "unexplained" => Self::Unexplained,
            _         => Self::All,
        }
    }
}

// ── ConnectionTable ────────────────────────────────────────────────

/// Row heights for the virtualized grid.
const ROW_H: f32 = 24.0;
const GROUP_H: f32 = 26.0;
const DETAIL_H: f32 = 222.0;
/// Program icon size in points (inside a 24-point row).
const ICON_SIDE: f32 = 16.0;
/// Bound on remembered fold choices (persisted with the session).
const MAX_GROUP_STATE: usize = 256;
/// Group key shared by every connection Windows won't name.
const UNIDENTIFIED_KEY: &str = "\u{1}unidentified";
/// Unnamed processes the Service Control Manager says run a service — named
/// by what they do, even without Administrator.
const SERVICES_KEY: &str = "\u{1}services";

/// One entry in the rendered display list (group headers and inline detail
/// panels interleave with data rows, so the grid sees a flat list).
enum Item {
    Group(usize),  // index into the frame's groups
    /// A data row; `tree` = drawn under a group header (Some(last member?)).
    Row(usize, Option<bool>),
    Detail(usize), // expanded detail panel for a record
}

/// A program's connections folded under one header, with the aggregate the
/// header shows (INTELLIGENCE_BATCH2 G5, inline): the grouped MONITOR reads as
/// a list of programs — what each is doing, how much, and whether any of it
/// needs a look — and opens into the connections themselves.
struct Group {
    key:        String,
    title:      String,
    /// Distinct member names (title first) — more than one when similar names
    /// from the same install folder fold together ("chrome.exe" + its helpers).
    names:      Vec<String>,
    members:    Vec<usize>,
    collapsed:  bool,
    /// Lowest `attention_rank` among members, and that member.
    worst:      u8,
    worst_i:    usize,
    foes:        usize,
    unexplained: usize,
    unidentified: usize,
    routine:     usize,
    friends:     usize,
    listening:   usize,
    live:        usize,
    dests:       Vec<String>,
    ports:       Vec<u16>,
    countries:   Vec<String>,
    /// Most common org, and how many distinct orgs.
    org:         String,
    orgs:        usize,
    oldest:      f64,
    pids:        Vec<u32>,
    services:    usize,
    tx:          u64,
    rx:          u64,
    frozen:      bool,
    unsigned:    bool,
    /// Some name in the group runs from more than one file.
    copies:      bool,
    /// The file whose icon the header shows (the title program's).
    icon_path:   String,
}

/// Service label for one PID, prepared for the table (see `core::services`).
#[derive(Debug, Clone, Default)]
pub struct SvcInfo {
    /// "SSDP Discovery" / "DCOM Server Process Launcher +3".
    pub label:  String,
    /// "SSDP Discovery (SSDPSRV), …" for the detail panel.
    pub full:   String,
    /// Lower-case names + display names, for search.
    pub search: String,
    /// How many services the PID hosts.
    pub count:  usize,
}

impl SvcInfo {
    pub fn from_services(s: &[crate::core::services::Service]) -> Self {
        let full = s.iter().map(|x| if x.display.is_empty() || x.display == x.name { x.name.clone() }
                                    else { format!("{} ({})", x.display, x.name) })
            .collect::<Vec<_>>().join(", ");
        let search = s.iter().map(|x| format!("{} {}", x.name, x.display)).collect::<Vec<_>>()
            .join(" ").to_lowercase();
        Self { label: crate::core::services::label(s), full, search, count: s.len() }
    }
}

pub struct ConnectionTable {
    pub sort:      SortState,
    pub filter:    FilterMode,
    pub search:    String,
    /// Selected connection, keyed by identity (not row position) so the
    /// selection — and the j/k/f/g/x keyboard actions that act on it — stays
    /// on the same connection when the list re-sorts or rows appear/vanish.
    pub selected:  Option<ConnectionKey>,
    /// Selected group header (grouped view) — exclusive with `selected`.
    pub selected_group: Option<String>,
    /// Inline-expanded connections, keyed by identity for the same reason.
    pub expanded:  HashSet<ConnectionKey>,
    /// Fold connections into one row per program (persisted).
    pub grouping:  bool,
    /// The user's own fold choices by group key (true = folded). Groups
    /// without one fold automatically when nothing in them needs a look.
    pub group_state: HashMap<String, bool>,
    /// PID → the Windows services it hosts (set by the app when it changes).
    pub services:  HashMap<u32, SvcInfo>,
    pub pending_actions: Vec<TableAction>,
    /// Visual-preview hook: expand the first settled public connection.
    pub preview_expand: bool,
    /// Visual-preview hook: unfold every program once.
    pub preview_unfold: bool,
    /// Visual-preview hook: draw a program header's hover card and menu
    /// (the harness can't hover or right-click).
    pub preview_menu: bool,
    /// Scroll the selection into view on the next frame (keyboard moves).
    scroll_to_sel: bool,
    /// Each program's own icon (read off the UI thread, cached by path).
    pub icons: ProgramIcons,
}

impl ConnectionTable {
    pub fn new() -> Self {
        Self {
            sort:     SortState::default(),
            filter:   FilterMode::All,
            search:   String::new(),
            selected: None,
            selected_group: None,
            expanded: HashSet::new(),
            grouping: true,
            group_state: HashMap::new(),
            services: HashMap::new(),
            pending_actions: Vec::new(),
            preview_expand: false,
            preview_unfold: false,
            preview_menu: false,
            scroll_to_sel: false,
            icons: ProgramIcons::new(),
        }
    }

    /// Remember a fold choice (bounded).
    fn set_folded(&mut self, key: &str, folded: bool) {
        self.group_state.insert(key.to_string(), folded);
        if self.group_state.len() > MAX_GROUP_STATE {
            if let Some(k) = self.group_state.keys().find(|k| k.as_str() != key).cloned() {
                self.group_state.remove(&k);
            }
        }
    }

    /// The group key a record folds under (see `family_map`).
    fn group_key_of(&self, rec: &ConnectionRecord, families: &HashMap<String, String>) -> String {
        if is_unidentified(rec) {
            return if self.services.contains_key(&rec.pid) { SERVICES_KEY } else { UNIDENTIFIED_KEY }.to_string();
        }
        let stem = program_stem(&rec.process_name);
        families.get(&stem).cloned().unwrap_or(stem)
    }

    /// Drain pending context-menu actions.
    pub fn take_actions(&mut self) -> Vec<TableAction> {
        std::mem::take(&mut self.pending_actions)
    }

    /// Filter + sort `records` into display order, returned as indices.
    ///
    /// Works on indices so the caller never clones the record list, and the
    /// comparators allocate nothing (the old version called `to_string()` /
    /// `to_lowercase()` / `geo.display()` inside `sort_by` — O(n log n)
    /// allocations every frame).
    pub fn display_order(&self, records: &[ConnectionRecord]) -> Vec<usize> {
        let search_lower = self.search.trim().to_lowercase();
        let mut idx: Vec<usize> = records.iter().enumerate()
            .filter(|(_, r)| self.filter.matches(r))
            .filter(|(_, r)| search_lower.is_empty() || self.search_hit(r, &search_lower))
            .map(|(i, _)| i)
            .collect();
        let asc = self.sort.ascending;
        let col = self.sort.column;
        idx.sort_by(|&ia, &ib| {
            let (a, b) = (&records[ia], &records[ib]);
            let ord = match col {
                // Attention first (G1): FOE, unexplained, ROUTINE, FRIEND,
                // endpoints — newest first within each.
                Column::Status     => attention_rank(a).cmp(&attention_rank(b))
                    .then_with(|| b.first_seen.partial_cmp(&a.first_seen).unwrap_or(std::cmp::Ordering::Equal)),
                Column::Process | Column::Spark => ci_cmp(&a.process_name, &b.process_name),
                Column::RemoteAddr => a.key.remote_addr.cmp(&b.key.remote_addr),
                Column::RemotePort => a.key.remote_port.cmp(&b.key.remote_port),
                Column::LocalAddr  => a.key.local_addr.cmp(&b.key.local_addr),
                Column::LocalPort  => a.key.local_port.cmp(&b.key.local_port),
                Column::State      => a.state.cmp(&b.state),
                Column::Geo        => (&a.geo.country_code, &a.geo.city).cmp(&(&b.geo.country_code, &b.geo.city)),
                Column::Org        => a.geo.asn.cmp(&b.geo.asn),
                Column::Duration   => a.first_seen.partial_cmp(&b.first_seen).unwrap_or(std::cmp::Ordering::Equal),
                Column::PID        => a.pid.cmp(&b.pid),
            };
            // Stable tiebreak so equal keys don't shuffle frame to frame.
            let ord = ord.then_with(|| a.key.local_port.cmp(&b.key.local_port))
                         .then_with(|| a.key.remote_addr.cmp(&b.key.remote_addr));
            if asc { ord } else { ord.reverse() }
        });
        idx
    }

    fn search_hit(&self, r: &ConnectionRecord, needle: &str) -> bool {
        contains_ci(&r.process_name, needle)
            || r.key.remote_addr.contains(needle)
            || r.key.local_addr.contains(needle)
            || contains_ci(&r.state, needle)
            || contains_ci(&r.geo.country_code, needle)
            || contains_ci(&r.geo.city, needle)
            || contains_ci(&r.geo.country_name, needle)
            || contains_ci(&r.geo.asn, needle)
            // "ssdp", "dns client", "wuauserv" find the svchost that runs it.
            || self.services.get(&r.pid).map_or(false, |s| s.search.contains(needle))
    }

    /// Filter records by current filter and search state (display order is
    /// not applied — see `display_order`).
    pub fn filter_records<'a>(&self, records: &'a [ConnectionRecord]) -> Vec<&'a ConnectionRecord> {
        let search_lower = self.search.trim().to_lowercase();
        records.iter()
            .filter(|r| self.filter.matches(r))
            .filter(|r| search_lower.is_empty() || self.search_hit(r, &search_lower))
            .collect()
    }

    fn grid_columns() -> Vec<GridColumn> {
        Column::all().iter().map(|&c| {
            let (min_w, weight, right) = match c {
                Column::Status     => (96.0, 0.0, false),
                Column::Process    => (130.0, 1.6, false),
                Column::RemoteAddr => (128.0, 1.3, false),
                Column::RemotePort => (58.0, 0.0, true),
                Column::LocalAddr  => (112.0, 1.0, false),
                Column::LocalPort  => (58.0, 0.0, true),
                Column::State      => (104.0, 0.2, false),
                Column::Geo        => (64.0, 0.6, false),
                Column::Org        => (120.0, 1.8, false),
                Column::Duration   => (72.0, 0.0, true),
                Column::PID        => (58.0, 0.0, true),
                Column::Spark      => (64.0, 0.0, false),
            };
            let g = GridColumn::new(c.label(), min_w, weight).tip(c.tooltip());
            if right { g.right() } else { g }
        }).collect()
    }

    /// Build the frame's display list: plain rows, or (grouped) one header
    /// per program with its connections under it. A program with a single
    /// connection is just its row — a header would only repeat it.
    fn build_items(&self, records: &[ConnectionRecord], order: &[usize], frozen: &HashSet<u32>)
        -> (Vec<Item>, Vec<Group>)
    {
        let mut items: Vec<Item> = Vec::with_capacity(order.len() + 8);
        let mut groups: Vec<Group> = Vec::new();
        if !self.grouping {
            for &i in order {
                items.push(Item::Row(i, None));
                if self.expanded.contains(&records[i].key) { items.push(Item::Detail(i)); }
            }
            return (items, groups);
        }
        let families = family_map(order.iter().map(|&i| &records[i]));
        // Preserve sort order: a group sits where its first member would, so
        // under the default attention sort the program that needs a look
        // comes first.
        let mut gi: HashMap<String, usize> = HashMap::new();
        for &i in order {
            let key = self.group_key_of(&records[i], &families);
            match gi.get(&key) {
                Some(&g) => groups[g].members.push(i),
                None => {
                    gi.insert(key.clone(), groups.len());
                    groups.push(Group::new(key, i));
                }
            }
        }
        for (g_idx, g) in groups.iter_mut().enumerate() {
            g.summarize(records, &self.services, frozen);
            // Automatic fold: nothing in it needs a look (no FOE, nothing
            // unexplained). The user's own choice always wins.
            g.collapsed = self.group_state.get(&g.key).copied().unwrap_or(g.worst >= 2);
            if g.members.len() == 1 {
                let i = g.members[0];
                items.push(Item::Row(i, None));
                if self.expanded.contains(&records[i].key) { items.push(Item::Detail(i)); }
                continue;
            }
            items.push(Item::Group(g_idx));
            if !g.collapsed {
                let n = g.members.len();
                for (k, &i) in g.members.iter().enumerate() {
                    items.push(Item::Row(i, Some(k + 1 == n)));
                    if self.expanded.contains(&records[i].key) { items.push(Item::Detail(i)); }
                }
            }
        }
        (items, groups)
    }

    fn item_is_selected(&self, it: &Item, records: &[ConnectionRecord], groups: &[Group]) -> bool {
        match it {
            Item::Group(g) => self.selected_group.as_deref() == Some(groups[*g].key.as_str()),
            Item::Row(i, _) => self.selected.as_ref() == Some(&records[*i].key),
            Item::Detail(_) => false,
        }
    }

    /// Render the connection table. `sparklines` is the per-process 10 s
    /// activity history (borrowed — previously cloned into the table every frame).
    pub fn show(&mut self, ui: &mut egui::Ui, records: &[ConnectionRecord],
                sparklines: &HashMap<String, VecDeque<u32>>, frozen: &HashSet<u32>) {
        let order = self.display_order(records);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();

        // Drop selection / expansion for connections that no longer exist.
        if let Some(sel) = &self.selected {
            if !order.iter().any(|&i| &records[i].key == sel) { self.selected = None; }
        }
        if !self.expanded.is_empty() {
            let live: HashSet<&ConnectionKey> = records.iter().map(|r| &r.key).collect();
            self.expanded.retain(|k| live.contains(k));
        }

        if self.preview_expand {
            if let Some(&i) = order.iter().find(|&&i| {
                let r = &records[i];
                r.key.protocol != "UDP" && !r.key.remote_addr.is_empty() && r.evidence.assessed && r.evidence.settled
                    && r.pid > 4 && !r.process_path.is_empty()
                    && !crate::utils::net::is_local_ip(&r.key.remote_addr)
            }) {
                self.expanded.insert(records[i].key.clone());
                self.selected = Some(records[i].key.clone());
                if self.grouping {
                    // Its program may be folded — open it so the detail shows.
                    let fam = family_map(order.iter().map(|&k| &records[k]));
                    let key = self.group_key_of(&records[i], &fam);
                    self.set_folded(&key, false);
                }
                self.preview_expand = false;
            }
        }

        // ── Build the display list ─────────────────────────────────
        let (mut items, mut groups) = self.build_items(records, &order, frozen);
        if self.preview_unfold && !groups.is_empty() {
            // Keep unfolding until the service snapshot has landed (it
            // regroups unnamed service processes).
            self.preview_unfold = self.services.is_empty();
            for g in groups.iter().filter(|g| g.members.len() > 1) { self.group_state.insert(g.key.clone(), false); }
            (items, groups) = self.build_items(records, &order, frozen);
        }
        if let Some(k) = &self.selected_group {
            if !items.iter().any(|it| matches!(it, Item::Group(g) if &groups[*g].key == k)) {
                self.selected_group = None;
            }
        }
        if self.keyboard(ui, records, &items, &groups) {
            (items, groups) = self.build_items(records, &order, frozen);
        }
        let heights: Vec<f32> = items.iter().map(|it| match it {
            Item::Group(_)  => GROUP_H,
            Item::Row(..)   => ROW_H,
            Item::Detail(_) => DETAIL_H,
        }).collect();

        if order.is_empty() {
            let msg = if records.is_empty() { "WAITING FOR CONNECTIONS\u{2026}" }
                      else { "NO CONNECTIONS MATCH THE CURRENT FILTER / SEARCH" };
            ui.vertical_centered(|ui| {
                ui.add_space(30.0);
                ui.label(egui::RichText::new(msg).monospace().size(theme::FS_MD).color(theme::COLOR_TEXT_DIM));
            });
            return;
        }

        // ── Render ─────────────────────────────────────────────────
        let cols = Self::grid_columns();
        let sort_col = Column::all().iter().position(|&c| c == self.sort.column).unwrap_or(0);
        let scroll_to = if std::mem::take(&mut self.scroll_to_sel) {
            items.iter().position(|it| self.item_is_selected(it, records, &groups))
        } else {
            None
        };
        let mut actions: Vec<TableAction> = Vec::new();
        let mut cmds: Vec<GroupCmd> = Vec::new();
        let mut new_selected: Option<ConnectionKey> = None;
        let mut new_selected_group: Option<String> = None;
        let mut toggle_expand: Option<ConnectionKey> = None;
        let selected = self.selected.clone();
        let selected_group = self.selected_group.clone();
        let services = &self.services;
        self.icons.drain(ui.ctx());
        let icons = &mut self.icons;
        let icon_px = (16.0 * ui.ctx().pixels_per_point()).round() as u32;

        let out = DataGrid::new("conn_table_v2", &cols)
            .sort(sort_col, self.sort.ascending)
            .scroll_to(scroll_to)
            .show(ui, &heights,
                |i| match &items[i] {
                    Item::Group(g)   => hash_of(&("g", &groups[*g].key)),
                    Item::Row(r, _)  => hash_of(&("r", &records[*r].key)),
                    Item::Detail(r)  => hash_of(&("d", &records[*r].key)),
                },
                |ui, row| {
                    let painter = ui.painter().clone();
                    match &items[row.idx] {
                        Item::Group(gi) => {
                            let g = &groups[*gi];
                            let is_sel = selected_group.as_deref() == Some(g.key.as_str());
                            let icon = icons.get(ui.ctx(), &g.icon_path, icon_px);
                            paint_group(&painter, row, g, is_sel, now, records, sparklines, icon);
                            if row.resp.clicked() {
                                cmds.push(GroupCmd::Fold(g.key.clone(), !g.collapsed));
                                new_selected_group = Some(g.key.clone());
                            }
                            let resp = row.resp.clone().on_hover_ui(|ui| group_tooltip(ui, g, records, services));
                            resp.context_menu(|ui| group_menu(ui, g, records, &mut cmds, &mut actions));
                        }
                        Item::Row(ri, tree) => {
                            let rec = &records[*ri];
                            let is_sel = selected.as_ref() == Some(&rec.key);
                            // Rows under a header share its icon; the rest carry their own.
                            let icon = if tree.is_none() && rec.pid > 4 {
                                icons.get(ui.ctx(), &rec.process_path, icon_px)
                            } else {
                                None
                            };
                            paint_row(&painter, row, rec, is_sel, now, sparklines, frozen.contains(&rec.pid),
                                *tree, services.get(&rec.pid), icon);
                            if row.resp.clicked() { new_selected = Some(rec.key.clone()); }
                            if row.resp.double_clicked() { toggle_expand = Some(rec.key.clone()); }
                            row.resp.context_menu(|ui| {
                                row_menu(ui, rec, frozen.contains(&rec.pid), &mut actions);
                            });
                        }
                        Item::Detail(ri) => paint_detail(&painter, row, &records[*ri], services.get(&records[*ri].pid)),
                    }
                });

        if self.preview_menu {
            // The busiest real program with outside destinations.
            if let Some(g) = groups.iter().filter(|g| !g.special() && g.members.len() > 1)
                .max_by_key(|g| (g.dests.iter().any(|d| !crate::utils::net::is_local_ip(d)), g.members.len()))
            {
                let base = ui.min_rect().min + egui::vec2(220.0, 60.0);
                egui::Area::new(egui::Id::new("preview_group_tip")).fixed_pos(base).show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| group_tooltip(ui, g, records, services));
                });
                let (mut c2, mut a2) = (Vec::new(), Vec::new());
                egui::Area::new(egui::Id::new("preview_group_menu")).fixed_pos(base + egui::vec2(760.0, 0.0))
                    .show(ui.ctx(), |ui| {
                        egui::Frame::menu(ui.style()).show(ui, |ui| group_menu(ui, g, records, &mut c2, &mut a2));
                    });
            }
        }

        if let Some(c) = out.header_clicked {
            let col = Column::all()[c];
            if self.sort.column == col {
                self.sort.ascending = !self.sort.ascending;
            } else {
                self.sort.column = col;
                self.sort.ascending = true;
            }
        }
        if let Some(k) = new_selected { self.selected = Some(k); self.selected_group = None; }
        if let Some(k) = new_selected_group { self.selected_group = Some(k); self.selected = None; }
        if let Some(k) = toggle_expand {
            if !self.expanded.remove(&k) { self.expanded.insert(k); }
        }
        for c in cmds {
            match c {
                GroupCmd::Fold(k, f) => self.set_folded(&k, f),
                GroupCmd::FoldAll(f) => {
                    for g in groups.iter().filter(|g| g.members.len() > 1) { self.set_folded(&g.key, f); }
                }
                GroupCmd::Auto => self.group_state.clear(),
                GroupCmd::ShowOnly(name) => self.search = name,
                GroupCmd::Ungroup => self.grouping = false,
            }
        }
        self.pending_actions.extend(actions);
    }

    fn select_item(&mut self, it: &Item, records: &[ConnectionRecord], groups: &[Group]) {
        match it {
            Item::Group(g) => { self.selected_group = Some(groups[*g].key.clone()); self.selected = None; }
            Item::Row(i, _) => { self.selected = Some(records[*i].key.clone()); self.selected_group = None; }
            Item::Detail(_) => {}
        }
        self.scroll_to_sel = true;
    }

    /// Keyboard: j/k or ↓/↑ walk the visible rows and program headers;
    /// Space/Enter opens a connection's detail or folds a program; ←/h folds
    /// the program you're in (the header takes the selection), →/l unfolds
    /// it or steps into it; f/g/x mark FOE / FRIEND / kick+block the selected
    /// connection. Returns true when a fold or detail changed.
    fn keyboard(&mut self, ui: &egui::Ui, records: &[ConnectionRecord], items: &[Item], groups: &[Group]) -> bool {
        if ui.memory(|m| m.focused().is_some()) || items.is_empty() { return false; }
        let pressed = |k: egui::Key| ui.input(|i| i.key_pressed(k) && !i.modifiers.any());
        let nav: Vec<&Item> = items.iter().filter(|it| !matches!(it, Item::Detail(_))).collect();
        if nav.is_empty() { return false; }
        let pos = nav.iter().position(|it| self.item_is_selected(it, records, groups));
        let down = pressed(egui::Key::J) || pressed(egui::Key::ArrowDown);
        let up = pressed(egui::Key::K) || pressed(egui::Key::ArrowUp);
        if down || up {
            let p = match pos {
                None => 0,
                Some(p) if down => (p + 1).min(nav.len() - 1),
                Some(p) => p.saturating_sub(1),
            };
            self.select_item(nav[p], records, groups);
            return false;
        }
        let Some(p) = pos else { return false };
        let fold = pressed(egui::Key::ArrowLeft) || pressed(egui::Key::H);
        let unfold = pressed(egui::Key::ArrowRight) || pressed(egui::Key::L);
        let toggle = pressed(egui::Key::Space) || pressed(egui::Key::Enter);
        match nav[p] {
            Item::Group(gi) => {
                let g = &groups[*gi];
                if toggle || (fold && !g.collapsed) {
                    let f = if toggle { !g.collapsed } else { true };
                    self.set_folded(&g.key, f);
                    return true;
                }
                if unfold {
                    if g.collapsed {
                        self.set_folded(&g.key, false);
                        return true;
                    }
                    if let Some(&i) = g.members.first() {
                        self.selected = Some(records[i].key.clone());
                        self.selected_group = None;
                        self.scroll_to_sel = true;
                    }
                }
            }
            Item::Row(i, tree) => {
                let rec = &records[*i];
                if pressed(egui::Key::F) { self.pending_actions.push(TableAction::MarkFoe(rec.key.remote_addr.clone())); }
                if pressed(egui::Key::G) { self.pending_actions.push(TableAction::MarkFriend(rec.key.remote_addr.clone())); }
                if pressed(egui::Key::X) { self.pending_actions.push(TableAction::KickAndBlock(rec.key.clone())); }
                if toggle {
                    if !self.expanded.remove(&rec.key) { self.expanded.insert(rec.key.clone()); }
                    return true;
                }
                if fold && tree.is_some() {
                    if let Some(g) = groups.iter().find(|g| g.members.contains(i)) {
                        let key = g.key.clone();
                        self.set_folded(&key, true);
                        self.selected_group = Some(key);
                        self.selected = None;
                        self.scroll_to_sel = true;
                        return true;
                    }
                }
            }
            Item::Detail(_) => {}
        }
        false
    }
}

/// What a group header's click / menu asked for (applied after the grid).
enum GroupCmd {
    Fold(String, bool),
    FoldAll(bool),
    /// Forget every fold choice: quiet programs fold, the rest open.
    Auto,
    ShowOnly(String),
    Ungroup,
}

// ── Program families ──────────────────────────────────────────────────

/// A shorter name must be at least this long to gather similar names
/// ("code" yes; "sh", "wsl" no).
const MIN_FAMILY_STEM: usize = 4;

/// Connections from a program Windows won't name (unelevated, or it exited
/// first) — one shared group rather than one per "PID:1234".
fn is_unidentified(r: &ConnectionRecord) -> bool {
    crate::core::process_resolver::is_placeholder_name(&r.process_name)
}

/// "Chrome.EXE" → "chrome": the case-insensitive name a group is keyed by.
pub fn program_stem(name: &str) -> String {
    let n = name.trim().to_lowercase();
    match n.strip_suffix(".exe") {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => n,
    }
}

/// The folder a program was installed into, for folding similar names of one
/// product together (`C:\Program Files\Google\Chrome\Application\chrome.exe`
/// → `pf\google`). `None` where a shared folder says nothing about the
/// product: Windows' own folders (everything lives there), Temp and Downloads
/// (every download is its own thing), and unknown paths.
pub fn install_root(path: &str) -> Option<String> {
    let p = path.trim().replace('/', "\\").to_lowercase();
    let parts: Vec<&str> = p.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 { return None; }
    let dirs = &parts[..parts.len() - 1];
    let find = |name: &str| dirs.iter().position(|d| *d == name);
    let pkg = |v: &str| v.split('_').next().unwrap_or(v).to_string();
    if dirs.get(1) == Some(&"windows") { return None; }
    if let Some(i) = find("windowsapps") { return dirs.get(i + 1).map(|v| format!("pkg\\{}", pkg(v))); }
    if matches!(dirs.get(1), Some(&"program files") | Some(&"program files (x86)")) {
        let i = if dirs.get(2) == Some(&"common files") { 3 } else { 2 };
        return dirs.get(i).map(|v| format!("pf\\{}", v));
    }
    if dirs.get(1) == Some(&"programdata") { return dirs.get(2).map(|v| format!("pd\\{}", v)); }
    if find("temp").is_some() || find("downloads").is_some() { return None; }
    if let Some(i) = find("appdata") {
        return match (dirs.get(i + 1).copied(), dirs.get(i + 2).copied()) {
            (Some("local"), Some("programs")) => dirs.get(i + 3).map(|v| format!("up\\{}", v)),
            (Some("local"), Some("packages")) => dirs.get(i + 3).map(|v| format!("pkg\\{}", pkg(v))),
            (Some("local") | Some("roaming") | Some("locallow"), Some(v)) => Some(format!("ad\\{}", v)),
            _ => None,
        };
    }
    // Anything else (another drive, a tools folder): drive + two folders.
    Some(dirs[..dirs.len().min(3)].join("\\"))
}

/// Stem → family stem, for the stems that fold into a shorter one.
/// Conservative on purpose: the shorter name must be a whole prefix of at
/// least `MIN_FAMILY_STEM` characters AND both must run from the same install
/// folder — "chrome_crashpad_handler" joins "chrome" from Google's folder,
/// but a lookalike elsewhere never joins anything by name alone.
pub fn fold_families(roots: &HashMap<String, HashSet<String>>) -> HashMap<String, String> {
    let mut stems: Vec<&String> = roots.keys().collect();
    stems.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    let mut fam: HashMap<String, String> = HashMap::new();
    for (bi, b) in stems.iter().enumerate() {
        let rb = &roots[*b];
        if rb.is_empty() { continue; }
        let parent = stems[..bi].iter().find(|a| {
            a.len() >= MIN_FAMILY_STEM && a.len() < b.len() && b.starts_with(a.as_str())
                && !roots[**a].is_disjoint(rb)
        });
        if let Some(a) = parent {
            // Shortest first, so `a` is already resolved to its own root.
            let root = fam.get(*a).cloned().unwrap_or_else(|| (*a).clone());
            fam.insert((*b).clone(), root);
        }
    }
    fam
}

fn family_map<'a>(recs: impl Iterator<Item = &'a ConnectionRecord>) -> HashMap<String, String> {
    // Distinct (name, file) first: hundreds of connections come from a few
    // dozen programs, and the path parsing then runs once per program file.
    let pairs: HashSet<(&str, &str)> = recs.filter(|r| !is_unidentified(r))
        .map(|r| (r.process_name.as_str(), r.process_path.as_str()))
        .collect();
    let mut roots: HashMap<String, HashSet<String>> = HashMap::new();
    for (name, path) in pairs {
        let e = roots.entry(program_stem(name)).or_default();
        if let Some(root) = install_root(path) { e.insert(root); }
    }
    fold_families(&roots)
}

impl Group {
    /// The unidentified / unnamed-services buckets (not a program).
    fn special(&self) -> bool { self.key.starts_with('\u{1}') }

    fn new(key: String, first: usize) -> Self {
        Self {
            key, title: String::new(), names: Vec::new(), members: vec![first], collapsed: false,
            worst: u8::MAX, worst_i: first, foes: 0, unexplained: 0, unidentified: 0, routine: 0,
            friends: 0, listening: 0, live: 0, dests: Vec::new(), ports: Vec::new(),
            countries: Vec::new(), org: String::new(), orgs: 0, oldest: f64::MAX, pids: Vec::new(),
            services: 0, tx: 0, rx: 0, frozen: false, unsigned: false, copies: false,
            icon_path: String::new(),
        }
    }

    fn summarize(&mut self, records: &[ConnectionRecord], services: &HashMap<u32, SvcInfo>,
                 frozen: &HashSet<u32>) {
        let mut dests: HashSet<&str> = HashSet::new();
        let mut ports: HashSet<u16> = HashSet::new();
        let mut countries: HashSet<&str> = HashSet::new();
        let mut orgs: HashMap<&str, usize> = HashMap::new();
        let mut pids: HashSet<u32> = HashSet::new();
        let mut paths: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut names: Vec<String> = Vec::new();
        for &i in &self.members {
            let r = &records[i];
            let rank = attention_rank(r);
            if rank < self.worst { self.worst = rank; self.worst_i = i; }
            match rank {
                0 => self.foes += 1,
                1 => self.unexplained += 1,
                2 => self.unidentified += 1,
                3 => self.routine += 1,
                4 => self.friends += 1,
                _ => self.listening += 1,
            }
            if r.state == "ESTABLISHED" { self.live += 1; }
            if rank != 5 {
                dests.insert(r.key.remote_addr.as_str());
                if r.key.remote_port != 0 { ports.insert(r.key.remote_port); }
                if !r.geo.country_code.is_empty() { countries.insert(r.geo.country_code.as_str()); }
                if !r.geo.asn.is_empty() { *orgs.entry(r.geo.asn.as_str()).or_default() += 1; }
            }
            if r.first_seen < self.oldest { self.oldest = r.first_seen; }
            pids.insert(r.pid);
            self.tx += r.tx_bytes;
            self.rx += r.rx_bytes;
            if frozen.contains(&r.pid) { self.frozen = true; }
            if unsigned_file(r) { self.unsigned = true; }
            if !names.iter().any(|n| n.eq_ignore_ascii_case(&r.process_name)) { names.push(r.process_name.clone()); }
            if !r.process_path.is_empty() {
                paths.entry(r.process_name.as_str()).or_default().insert(r.process_path.as_str());
            }
        }
        self.copies = paths.values().any(|s| s.len() > 1);
        let mut d: Vec<String> = dests.into_iter().map(str::to_string).collect();
        d.sort();
        self.dests = d;
        let mut pv: Vec<u16> = ports.into_iter().collect();
        pv.sort_unstable();
        self.ports = pv;
        let mut cv: Vec<String> = countries.into_iter().map(str::to_string).collect();
        cv.sort();
        self.countries = cv;
        self.orgs = orgs.len();
        self.org = orgs.iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0)))
            .map(|(o, _)| o.to_string()).unwrap_or_default();
        let mut pv: Vec<u32> = pids.into_iter().collect();
        pv.sort_unstable();
        self.services = pv.iter().filter_map(|p| services.get(p)).map(|s| s.count).sum();
        self.pids = pv;
        // Title: the family's own program ("chrome.exe" over its helpers).
        if self.key == UNIDENTIFIED_KEY {
            self.title = "unidentified".into();
        } else if self.key == SERVICES_KEY {
            self.title = "service hosts".into();
        } else if let Some(k) = names.iter().position(|n| program_stem(n) == self.key) {
            let t = names.remove(k);
            names.insert(0, t);
        }
        if self.title.is_empty() { self.title = names.first().cloned().unwrap_or_default(); }
        self.names = names;
        if !self.special() {
            self.icon_path = self.members.iter().map(|&i| &records[i])
                .find(|r| r.pid > 4 && !r.process_path.is_empty() && r.process_name.eq_ignore_ascii_case(&self.title))
                .map(|r| r.process_path.clone()).unwrap_or_default();
        }
    }
}

// ── Row painting ───────────────────────────────────────────────────

fn hash_of(v: &impl std::hash::Hash) -> u64 {
    use std::hash::Hasher;
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// Attention-first order (INTELLIGENCE_BATCH2 G1):
/// 0 FOE · 1 a named program the evidence doesn't explain · 2 a program
/// Windows won't name (unelevated) or Windows itself · 3 ROUTINE · 4 FRIEND
/// · 5 endpoints with no remote peer (UDP / listening) — the least
/// informative rows used to sort first.
pub fn attention_rank(r: &ConnectionRecord) -> u8 {
    if r.classification == Classification::Foe { return 0; }
    if r.key.protocol == "UDP" || r.key.remote_addr.is_empty() { return 5; }
    match r.classification {
        Classification::Friend => 4,
        _ if r.evidence.routine => 3,
        _ if r.pid <= 4 || crate::core::process_resolver::is_placeholder_name(&r.process_name) => 2,
        _ => 1,
    }
}

/// Case-insensitive ASCII compare without allocating.
fn ci_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    a.bytes().map(|c| c.to_ascii_lowercase()).cmp(b.bytes().map(|c| c.to_ascii_lowercase()))
}

/// Case-insensitive substring test (`needle` must already be lowercase).
fn contains_ci(hay: &str, needle: &str) -> bool {
    if hay.is_ascii() {
        hay.as_bytes().windows(needle.len().max(1))
            .any(|w| w.iter().zip(needle.as_bytes()).all(|(h, n)| h.to_ascii_lowercase() == *n))
            && needle.len() <= hay.len()
    } else {
        hay.to_lowercase().contains(needle)
    }
}

/// There is a program file whose signature was checked and failed. System
/// Idle (no file), System (PID 4 — the resolver's bare "ntoskrnl.exe" is not a
/// path anyone can verify) and programs Windows won't name have nothing to
/// check, so they are never called unsigned.
fn unsigned_file(rec: &ConnectionRecord) -> bool {
    !rec.signed && !rec.sig_pending && rec.pid > 4 && !rec.process_path.is_empty()
}

/// Status pill (text, fg, bg) for a connection — shared by rows and the
/// group header that speaks for its worst member.
fn verdict_pill(rec: &ConnectionRecord) -> (&'static str, egui::Color32, egui::Color32) {
    let routine = rec.classification == Classification::Unknown && rec.evidence.routine;
    let fg = if routine { theme::COLOR_ROUTINE } else { theme::classification_color(rec.classification) };
    let (txt, bg) = match rec.classification {
        Classification::Friend  => ("FRIEND",  egui::Color32::from_rgb(22, 52, 26)),
        Classification::Foe     => ("FOE",     egui::Color32::from_rgb(78, 20, 20)),
        Classification::Unknown if routine => ("ROUTINE", theme::COLOR_ROUTINE_PILL),
        Classification::Unknown => ("UNKNOWN", egui::Color32::from_rgb(40, 36, 16)),
    };
    (txt, fg, bg)
}

/// Last-5-buckets activity mini-bars. Painted rather than drawn with ▁▂▃
/// block glyphs, which the bundled font lacks (they fell back to a solid box).
fn paint_spark(p: &egui::Painter, c: egui::Rect, samples: &[u32]) {
    const N: usize = 5;
    let samples = &samples[samples.len().saturating_sub(N)..];
    let max_v = samples.iter().copied().max().unwrap_or(0).max(1);
    let bw = 6.0;
    let gap = 3.0;
    let x0 = c.left() + grid::CELL_PAD;
    let base = c.bottom() - 5.0;
    let full = c.height() - 10.0;
    let off = N - samples.len();
    for k in 0..N {
        let x = x0 + k as f32 * (bw + gap);
        p.rect_filled(egui::Rect::from_min_max(egui::pos2(x, base - full), egui::pos2(x + bw, base)),
            1.0, egui::Color32::from_rgb(26, 24, 16));
        if k >= off {
            let v = samples[k - off];
            if v > 0 {
                let hh = (v as f32 / max_v as f32 * full).max(2.0);
                p.rect_filled(egui::Rect::from_min_max(egui::pos2(x, base - hh), egui::pos2(x + bw, base)),
                    1.0, theme::P_PHOSPHOR);
            }
        }
    }
}

/// ORG cell: the network-type tag (if any) then the org text.
fn paint_org(p: &egui::Painter, c: egui::Rect, asn: &str, text: &str, col: egui::Color32, fs: f32) {
    let mut tc = c;
    if let Some(t) = crate::core::infra::classify(asn) {
        let (fg, bg) = theme::infra_pill(t);
        tc.min.x = grid::cell_pill(p, c, c.left() + grid::CELL_PAD, t.tag(), fg, bg) - 2.0;
    }
    grid::cell_text(p, tc, text, col, fs, false, false);
}

/// One line of differently-coloured runs, elided with … to `max_w`.
fn runs_galley(p: &egui::Painter, runs: &[(String, egui::Color32, f32)], max_w: f32)
    -> std::sync::Arc<egui::Galley>
{
    let mut job = egui::text::LayoutJob::default();
    for (t, c, size) in runs {
        job.append(t, 0.0, egui::TextFormat { font_id: egui::FontId::monospace(*size), color: *c, ..Default::default() });
    }
    job.wrap = egui::text::TextWrapping { max_width: max_w.max(4.0), max_rows: 1, break_anywhere: true,
                                          overflow_character: Some('\u{2026}') };
    p.layout_job(job)
}

#[allow(clippy::too_many_arguments)]
fn paint_row(p: &egui::Painter, row: &RowCtx, rec: &ConnectionRecord, selected: bool, now: f64,
             sparklines: &HashMap<String, VecDeque<u32>>, frozen: bool,
             tree: Option<bool>, svc: Option<&SvcInfo>, icon: Option<egui::TextureId>) {
    let alt = row.idx % 2 == 1;
    // ROUTINE (C2): an UNKNOWN every fact explains — drawn quieter so the
    // unexplained rows carry the eye.
    let routine = rec.classification == Classification::Unknown && rec.evidence.routine;
    let cls_col = if routine { theme::COLOR_ROUTINE } else { theme::classification_color(rec.classification) };
    let accent = match rec.classification {
        Classification::Foe     => egui::Color32::from_rgb(220, 70, 70),
        Classification::Friend  => egui::Color32::from_rgb(80, 190, 100),
        Classification::Unknown if routine => egui::Color32::from_rgb(64, 61, 46),
        Classification::Unknown => egui::Color32::from_rgb(110, 98, 52),
    };
    let bg = if routine {
        if alt { theme::COLOR_ROUTINE_BG_ALT } else { theme::COLOR_ROUTINE_BG }
    } else {
        theme::classification_bg(rec.classification, alt)
    };
    grid::row_background(p, row, bg, accent, selected);

    let dim = egui::Color32::from_rgb(150, 148, 138);
    let fs = theme::FS_MD;
    let is_udp = rec.key.protocol == "UDP";

    // 0 — Status pill + [B]/[HP] markers
    {
        let c = row.cell(0);
        let (txt, fg, bg) = verdict_pill(rec);
        let mut x = grid::cell_pill(p, c, c.left() + grid::CELL_PAD, txt, fg, bg) + 4.0;
        for (flag, on, col) in [("B", rec.blocked, egui::Color32::from_rgb(235, 90, 90)),
                                ("HP", rec.honeypot_suspect, egui::Color32::from_rgb(235, 150, 50)),
                                ("\u{2744}", frozen, theme::COLOR_FROZEN),
                                ("!?", rec.verdict_reason.starts_with(crate::core::tracker::CONTESTED_PREFIX), theme::SEV_MEDIUM)] {
            if on {
                let g = p.layout_no_wrap(flag.to_string(), egui::FontId::monospace(theme::FS_XS), col);
                p.galley(egui::pos2(x, c.center().y - g.size().y / 2.0), g.clone(), col);
                x += g.size().x + 4.0;
            }
        }
    }
    // 1 — Process (+ the service it runs, + unsigned marker). Under a group
    // header the cell carries a tree line tying the row to its program.
    {
        let mut c = row.cell(1);
        if let Some(last) = tree {
            let x = c.left() + 9.0;
            let y_end = if last { c.center().y } else { c.bottom() };
            let st = egui::Stroke::new(1.0_f32, theme::COLOR_TREE);
            p.vline(x, c.top()..=y_end, st);
            p.hline(x..=x + 6.0, c.center().y, st);
            c.min.x += 14.0;
        } else {
            // Icon slot (kept even when there is no icon, so names line up).
            if let Some(t) = icon { icons::paint(p, t, c.left() + grid::CELL_PAD, c, ICON_SIDE); }
            c.min.x += ICON_SIDE + 4.0;
        }
        // Only claim "unsigned" when there is a binary to check — System,
        // Idle and unresolved PIDs have no path (and were all flagged).
        let unsigned = unsigned_file(rec);
        let text_cell = if unsigned { egui::Rect::from_min_max(c.min, egui::pos2(c.right() - 18.0, c.bottom())) } else { c };
        let name_col = if rec.process_name.starts_with('<') { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT };
        match svc.filter(|s| !s.label.is_empty()) {
            // Windows won't name it, but the service it runs is known: lead
            // with that ("SSDP Discovery  service") instead of "<exited>".
            Some(s) if is_unidentified(rec) => {
                let g = runs_galley(p, &[(s.label.clone(), theme::COLOR_TEXT, fs),
                                         ("  service".to_string(), theme::COLOR_TEXT_DIM, theme::FS_SM)],
                                    text_cell.width() - grid::CELL_PAD * 2.0);
                p.galley(egui::pos2(text_cell.left() + grid::CELL_PAD, text_cell.center().y - g.size().y / 2.0),
                         g, theme::COLOR_TEXT);
            }
            // "svchost.exe · SSDP Discovery" — which job this svchost does.
            Some(s) => {
                let g = runs_galley(p, &[(rec.process_name.clone(), name_col, fs),
                                         (format!("  {}", s.label), theme::COLOR_SERVICE, theme::FS_SM)],
                                    text_cell.width() - grid::CELL_PAD * 2.0);
                p.galley(egui::pos2(text_cell.left() + grid::CELL_PAD, text_cell.center().y - g.size().y / 2.0),
                         g, name_col);
            }
            None => grid::cell_text(p, text_cell, &rec.process_name, name_col, fs, false, false),
        }
        if unsigned {
            p.text(egui::pos2(c.right() - grid::CELL_PAD, c.center().y), egui::Align2::RIGHT_CENTER,
                "!", egui::FontId::monospace(fs), egui::Color32::from_rgb(220, 120, 45));
        }
    }
    // 2 — Remote address
    if is_udp || rec.key.remote_addr.is_empty() {
        grid::cell_text(p, row.cell(2), "\u{2014}  (listening)", egui::Color32::from_rgb(80, 78, 70), fs, false, false);
    } else {
        grid::cell_text(p, row.cell(2), &rec.key.remote_addr, cls_col, fs, false, false);
    }
    // 3 — Remote port
    let rport = if is_udp || rec.key.remote_port == 0 { "\u{2014}".to_string() } else { rec.key.remote_port.to_string() };
    grid::cell_text(p, row.cell(3), &rport, dim, fs, true, false);
    // 4/5 — Local endpoint
    grid::cell_text(p, row.cell(4), &rec.key.local_addr, dim, fs, false, false);
    grid::cell_text(p, row.cell(5), &rec.key.local_port.to_string(), dim, fs, true, false);
    // 6 — State (dot + label)
    {
        let c = row.cell(6);
        let sc = theme::state_color(&rec.state);
        p.circle_filled(egui::pos2(c.left() + grid::CELL_PAD + 3.0, c.center().y), 3.0, sc);
        let tc = egui::Rect::from_min_max(egui::pos2(c.left() + 10.0, c.top()), c.max);
        grid::cell_text(p, tc, &rec.state, sc, fs - 0.5, false, false);
    }
    // 7 — Country
    let geo = if rec.geo.country_code.is_empty() && rec.geo.city.is_empty() {
        "\u{2014}".to_string()
    } else {
        rec.geo.display()
    };
    grid::cell_text(p, row.cell(7), &geo, dim, fs, false, false);
    // 8 — Org / ASN, with the network's kind (C5) as a small tag.
    paint_org(p, row.cell(8), &rec.geo.asn, &rec.geo.asn, dim, fs);
    // 9 — Duration
    grid::cell_text(p, row.cell(9), &format_duration(now - rec.first_seen), dim, fs, true, false);
    // 10 — PID
    grid::cell_text(p, row.cell(10), &rec.pid.to_string(), dim, fs, true, false);
    // 11 — Activity mini-bars (last 5 × 10 s buckets).
    {
        let samples: Vec<u32> = sparklines.get(&rec.process_name)
            .map(|h| h.iter().copied().collect()).unwrap_or_default();
        paint_spark(p, row.cell(11), &samples);
    }
}

/// A program's header row: every column carries the aggregate of its
/// connections, so a folded program still answers "what is it doing, and does
/// any of it need a look?" — the worst verdict (never hidden by folding), the
/// verdict mix in words, destinations, ports, countries, networks, age, PIDs
/// and the program's combined activity.
#[allow(clippy::too_many_arguments)]
fn paint_group(p: &egui::Painter, row: &RowCtx, g: &Group, selected: bool, now: f64,
               records: &[ConnectionRecord], sparklines: &HashMap<String, VecDeque<u32>>,
               icon: Option<egui::TextureId>) {
    let r = row.rect;
    let fill = if selected { theme::COLOR_SELECTION }
               else if row.resp.hovered() { grid::lift(theme::COLOR_GROUP_BG, 10) }
               else { theme::COLOR_GROUP_BG };
    p.rect_filled(r, 0.0, fill);
    let accent = if g.foes > 0 { egui::Color32::from_rgb(220, 70, 70) }
                 else if g.unexplained > 0 { egui::Color32::from_rgb(160, 138, 60) }
                 else { theme::COLOR_GROUP_RULE };
    p.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(3.0, r.height())), 0.0, accent);
    p.hline(r.x_range(), r.top() + 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_GROUP_RULE));
    p.hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_GROUP_RULE));
    if selected {
        p.rect_stroke(r.shrink(0.5), 0.0, egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(120, 104, 50)));
    }
    let fs = theme::FS_MD;
    let sm = theme::FS_SM;
    let dim = egui::Color32::from_rgb(150, 148, 138);
    let n = g.members.len();

    // 0 — fold arrow + the worst member's verdict. A program with nothing
    // but open ports says LISTENING rather than a verdict about no one.
    {
        let c = row.cell(0);
        let arrow = if g.collapsed { "\u{25B6}" } else { "\u{25BC}" };
        p.text(egui::pos2(c.left() + grid::CELL_PAD, c.center().y), egui::Align2::LEFT_CENTER,
            arrow, egui::FontId::monospace(theme::FS_XS), theme::P_PHOSPHOR);
        let (txt, fg, bg) = if g.worst >= 5 {
            ("LISTENING", theme::COLOR_LISTEN, theme::COLOR_LISTEN_PILL)
        } else {
            verdict_pill(&records[g.worst_i])
        };
        grid::cell_pill(p, c, c.left() + grid::CELL_PAD + 14.0, txt, fg, bg);
    }
    // 1 — the program's icon, name, how many connections, what else is folded in.
    {
        let mut c = row.cell(1);
        if let Some(t) = icon { icons::paint(p, t, c.left() + grid::CELL_PAD, c, ICON_SIDE); }
        c.min.x += ICON_SIDE + 4.0;
        let mut markers: Vec<(&str, egui::Color32)> = Vec::new();
        if g.frozen { markers.push(("\u{2744}", theme::COLOR_FROZEN)); }
        if g.unsigned { markers.push(("!", egui::Color32::from_rgb(220, 120, 45))); }
        let mut mx = c.right() - grid::CELL_PAD;
        for (m, col) in markers.iter().rev() {
            let gl = p.layout_no_wrap(m.to_string(), egui::FontId::monospace(fs), *col);
            mx -= gl.size().x;
            p.galley(egui::pos2(mx, c.center().y - gl.size().y / 2.0), gl, *col);
            mx -= 4.0;
        }
        let title_col = if g.key == UNIDENTIFIED_KEY { theme::COLOR_TEXT_DIM } else { theme::COLOR_GOLD_BRIGHT };
        let mut runs = vec![(g.title.clone(), title_col, fs), (format!("  \u{00D7}{}", n), dim, sm)];
        if g.names.len() > 1 && !g.special() {
            runs.push((format!("  +{} similar", g.names.len() - 1), theme::COLOR_SERVICE, sm));
        }
        if g.services > 0 {
            runs.push((format!("  {} service{}", g.services, if g.services == 1 { "" } else { "s" }), theme::COLOR_SERVICE, sm));
        }
        if g.copies { runs.push(("  2+ copies".to_string(), theme::SEV_MEDIUM, sm)); }
        let gal = runs_galley(p, &runs, mx - c.left() - grid::CELL_PAD * 2.0);
        p.galley(egui::pos2(c.left() + grid::CELL_PAD, c.center().y - gal.size().y / 2.0), gal, title_col);
    }
    // 2 / 3 — where it talks to.
    let dash = "\u{2014}".to_string();
    let (dest, dest_c) = match g.dests.len() {
        0 => ("\u{2014}  (listening only)".to_string(), egui::Color32::from_rgb(80, 78, 70)),
        1 => (g.dests[0].clone(), theme::COLOR_TEXT),
        k => (format!("{} destinations", k), theme::COLOR_TEXT),
    };
    grid::cell_text(p, row.cell(2), &dest, dest_c, sm, false, false);
    let port = match g.ports.len() { 0 => dash.clone(), 1 => g.ports[0].to_string(), k => format!("{} ports", k) };
    grid::cell_text(p, row.cell(3), &port, dim, sm, true, false);
    // 4–5 — the verdict mix, in words (meaning never rides on colour alone).
    {
        let c = row.span(4, 5);
        let mut runs: Vec<(String, egui::Color32, f32)> = Vec::new();
        for (k, word, col) in [(g.foes, "FOE", theme::COLOR_FOE),
                               (g.unexplained, "unexplained", theme::COLOR_UNKNOWN),
                               (g.unidentified, "unidentified", egui::Color32::from_rgb(140, 136, 120)),
                               (g.routine, "routine", theme::COLOR_ROUTINE),
                               (g.friends, "friend", theme::COLOR_FRIEND),
                               (g.listening, "listening", theme::COLOR_LISTEN)] {
            if k == 0 { continue; }
            if !runs.is_empty() { runs.push(("  \u{00B7}  ".into(), egui::Color32::from_rgb(70, 66, 50), sm)); }
            runs.push((format!("{} {}", k, word), col, sm));
        }
        let gal = runs_galley(p, &runs, c.width() - grid::CELL_PAD * 2.0);
        p.galley(egui::pos2(c.left() + grid::CELL_PAD, c.center().y - gal.size().y / 2.0), gal, dim);
    }
    // 6 — how many are talking right now.
    if g.live > 0 {
        let c = row.cell(6);
        let sc = theme::state_color("ESTABLISHED");
        p.circle_filled(egui::pos2(c.left() + grid::CELL_PAD + 3.0, c.center().y), 3.0, sc);
        let tc = egui::Rect::from_min_max(egui::pos2(c.left() + 10.0, c.top()), c.max);
        grid::cell_text(p, tc, &format!("{} open", g.live), sc, sm, false, false);
    } else {
        grid::cell_text(p, row.cell(6), &dash, egui::Color32::from_rgb(80, 78, 70), sm, false, false);
    }
    // 7 / 8 — countries and networks.
    let geo = match g.countries.len() { 0 => dash.clone(), 1 => g.countries[0].clone(),
                                        k => format!("{} +{}", g.countries[0], k - 1) };
    grid::cell_text(p, row.cell(7), &geo, dim, sm, false, false);
    let org = if g.orgs > 1 { format!("{}  +{}", g.org, g.orgs - 1) } else { g.org.clone() };
    paint_org(p, row.cell(8), &g.org, &org, dim, sm);
    // 9 / 10 — age of its oldest connection; its processes.
    let age = if g.oldest < f64::MAX { format_duration(now - g.oldest) } else { dash.clone() };
    grid::cell_text(p, row.cell(9), &age, dim, sm, true, false);
    let pid = match g.pids.len() { 1 => g.pids[0].to_string(), k => format!("{} PIDs", k) };
    grid::cell_text(p, row.cell(10), &pid, dim, sm, true, false);
    // 11 — the family's combined activity.
    {
        let mut sum = [0u32; 5];
        for name in &g.names {
            if let Some(h) = sparklines.get(name) {
                for (k, v) in h.iter().rev().take(5).enumerate() { sum[4 - k] = sum[4 - k].saturating_add(*v); }
            }
        }
        paint_spark(p, row.cell(11), &sum);
    }
}

/// Hover card for a program header: the plain story behind the numbers.
fn group_tooltip(ui: &mut egui::Ui, g: &Group, records: &[ConnectionRecord], services: &HashMap<u32, SvcInfo>) {
    let head = |ui: &mut egui::Ui, t: &str| {
        ui.label(egui::RichText::new(t).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
    };
    let line = |ui: &mut egui::Ui, t: &str, c: egui::Color32| {
        ui.label(egui::RichText::new(t).monospace().size(theme::FS_SM).color(c));
    };
    ui.set_max_width(460.0);
    let n = g.members.len();
    head(ui, &format!("{} \u{2014} {} connection{} from {} process{}", g.title, n, if n == 1 { "" } else { "s" },
        g.pids.len(), if g.pids.len() == 1 { "" } else { "es" }));
    if g.key == UNIDENTIFIED_KEY {
        line(ui, "Windows only names these programs for an Administrator, or they closed before they could be named.",
             theme::COLOR_TEXT);
    } else if g.key == SERVICES_KEY {
        line(ui, "Windows won't name these programs without Administrator, but it does say which service each one runs.",
             theme::COLOR_TEXT);
    }
    if g.names.len() > 1 && !g.special() {
        line(ui, &format!("Similar names from the same install folder: {}", g.names.join(", ")), theme::COLOR_TEXT);
    }
    if g.copies {
        line(ui, "The same name runs from more than one file \u{2014} open a row to compare their signers.",
             theme::SEV_MEDIUM);
    }
    let mut hosted: Vec<String> = Vec::new();
    for pid in &g.pids {
        if let Some(s) = services.get(pid) {
            if !s.full.is_empty() { hosted.push(format!("PID {}: {}", pid, s.full)); }
        }
    }
    if !hosted.is_empty() {
        line(ui, "Windows services inside:", theme::COLOR_TEXT_DIM);
        for h in hosted.iter().take(8) { line(ui, &format!("  {}", h), theme::COLOR_SERVICE); }
        if hosted.len() > 8 { line(ui, &format!("  \u{2026} and {} more", hosted.len() - 8), theme::COLOR_TEXT_DIM); }
    }
    if g.tx > 0 || g.rx > 0 {
        line(ui, &format!("Sent {}  \u{00B7}  received {}", human_bytes(g.tx), human_bytes(g.rx)), theme::COLOR_TEXT);
    }
    let wr = &records[g.worst_i];
    if g.foes + g.unexplained > 0 && wr.evidence.assessed && !wr.evidence.factors.is_empty() {
        line(ui, &format!("Needs a look: {} \u{2192} {}", wr.key.remote_addr, wr.evidence.summary(2)), theme::COLOR_UNKNOWN);
    } else if g.foes + g.unexplained == 0 {
        line(ui, "Nothing here needs a look right now \u{2014} folded to keep the list calm.", theme::COLOR_ROUTINE);
    }
    line(ui, "click fold/unfold  \u{00B7}  \u{2190}/\u{2192} on the keyboard  \u{00B7}  right-click for more",
         egui::Color32::from_rgb(110, 100, 66));
}

/// Right-click menu on a program header.
fn group_menu(ui: &mut egui::Ui, g: &Group, records: &[ConnectionRecord], cmds: &mut Vec<GroupCmd>,
              actions: &mut Vec<TableAction>) {
    ui.label(egui::RichText::new(&g.title).monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
    ui.separator();
    if let Some(pe) = crate::core::field_guide::for_process(&g.title) {
        if ui.button(format!("\u{1F4D6} About this program: {}", pe.name)).on_hover_text(pe.plain).clicked() {
            actions.push(TableAction::Explain(pe.id));
            ui.close_menu();
        }
        ui.separator();
    }
    let mut item = |ui: &mut egui::Ui, label: &str, c: GroupCmd| {
        if ui.button(label).clicked() { cmds.push(c); ui.close_menu(); }
    };
    if g.collapsed { item(ui, "\u{25BC} Unfold", GroupCmd::Fold(g.key.clone(), false)); }
    else { item(ui, "\u{25B6} Fold", GroupCmd::Fold(g.key.clone(), true)); }
    item(ui, "Unfold every program", GroupCmd::FoldAll(false));
    item(ui, "Fold every program", GroupCmd::FoldAll(true));
    item(ui, "Automatic (fold what needs no look)", GroupCmd::Auto);
    ui.separator();
    if !g.special() && g.names.len() == 1 {
        item(ui, &format!("\u{1F50D} Show only {}", g.title), GroupCmd::ShowOnly(g.title.clone()));
    }
    item(ui, "One row per connection (ungroup)", GroupCmd::Ungroup);

    // Program actions — the same ones a row offers, for the whole program.
    // Real programs only: not Windows itself (PID ≤ 4), not the unnamed
    // buckets, and never a family (a policy or freeze is per program).
    let r0 = &records[g.members[0]];
    let named = !g.special() && g.names.len() == 1 && g.pids.iter().all(|&p| p > 4);
    if !named { return; }
    let mut act = |ui: &mut egui::Ui, label: &str, tip: &str, a: TableAction| {
        if ui.button(label).on_hover_text(tip).clicked() { actions.push(a); ui.close_menu(); }
    };
    ui.separator();
    act(ui, &format!("\u{1F4C1} Save a case file about {}", g.title),
        "Everything known about this program \u{2014} file, signature, connections and why, alerts, incidents, actions \u{2014} written to data\\cases as a printable page. It stays on this computer.",
        TableAction::CaseFile(g.title.clone()));
    let external = g.dests.iter().any(|d| !d.is_empty() && !crate::utils::net::is_local_ip(d));
    if external {
        ui.separator();
        act(ui, &format!("\u{1F5FA} Show {} on the map", g.title),
            "The map shows only this program \u{2014} thicker arcs = more traffic; with 24H on, where it went in the \
             last 24 hours. \u{00D7} on the map shows everything again.",
            TableAction::ShowOnMap(g.title.clone()));
        act(ui, &format!("\u{1F6E1} Zero-Trust: learn {}'s destinations (MONITOR)", g.title),
            "Builds an allowlist from what this program already talks to. MONITOR only flags \
             anything new \u{2014} nothing is blocked until you switch it to ENFORCE on the POLICY tab.",
            TableAction::ZtLearn(g.title.clone()));
    }
    if g.pids.len() == 1 && !crate::core::action_center::is_protected_process(&g.title) {
        ui.separator();
        if g.frozen {
            act(ui, &format!("\u{2744} Thaw {}", g.title), "Resume it and lift its network jail.",
                TableAction::Thaw(g.pids[0]));
        } else {
            act(ui, &format!("\u{2744} Freeze {} (30 min)", g.title),
                "Pause the program and cut its network \u{2014} THAW undoes both; it thaws itself after 30 minutes.",
                TableAction::Freeze(g.pids[0], g.title.clone(), r0.process_path.clone()));
        }
    }
}

fn paint_detail(p: &egui::Painter, row: &RowCtx, rec: &ConnectionRecord, svc: Option<&SvcInfo>) {
    let r = row.rect;
    p.rect_filled(r, 0.0, egui::Color32::from_rgb(16, 15, 10));
    p.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(3.0, r.height())), 0.0,
        egui::Color32::from_rgb(120, 104, 50));
    p.hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0_f32, egui::Color32::from_rgb(60, 54, 30)));

    let lbl = theme::COLOR_TEXT_DIM;
    let val = theme::COLOR_TEXT;
    let fs = theme::FS_SM;
    let line_h = 16.0;
    // Two columns of "LABEL value" lines.
    let col_w = ((r.width() - 40.0) / 2.0).max(200.0);
    let mut lines_l: Vec<(&str, String, egui::Color32)> = Vec::new();
    let mut lines_r: Vec<(&str, String, egui::Color32)> = Vec::new();

    lines_l.push(("PATH", if rec.process_path.is_empty() { "\u{2014}".into() } else { rec.process_path.clone() }, val));
    if let Some(s) = svc.filter(|s| !s.full.is_empty()) {
        lines_l.push(("SERVICE", s.full.clone(), theme::COLOR_SERVICE));
    }
    if !rec.parent_process_name.is_empty() {
        lines_l.push(("PARENT", rec.parent_process_name.clone(), val));
    }
    let (sig, sig_c) = if rec.pid <= 4 {
        ("\u{2014} Windows itself (the kernel) \u{2014} no program file to check".to_string(), theme::COLOR_TEXT_DIM)
    } else if rec.process_path.is_empty() {
        // No file (a program Windows won't name without Administrator):
        // nothing to verify — never claim "unsigned".
        ("\u{2014} no program file to check".to_string(), theme::COLOR_TEXT_DIM)
    } else if rec.sig_pending {
        ("\u{2026} verifying signature (background)".to_string(), egui::Color32::from_rgb(170, 160, 120))
    } else if rec.signed {
        let cn = if rec.signer.is_empty() { "unknown signer".to_string() } else { rec.signer.clone() };
        (format!("\u{2714} SIGNED  {}", cn), egui::Color32::from_rgb(90, 190, 90))
    } else {
        ("\u{2716} UNSIGNED \u{2014} verify manually".to_string(), egui::Color32::from_rgb(225, 95, 70))
    };
    lines_l.push(("SIG", sig, sig_c));
    if !rec.spawn_chain.is_empty() {
        let mut parts: Vec<&str> = rec.spawn_chain.iter().rev().map(|s| s.as_str()).collect();
        parts.push(&rec.process_name);
        lines_l.push(("CHAIN", parts.join(" \u{2192} "), egui::Color32::from_rgb(205, 165, 65)));
    }
    let mut flags = format!("{}  PID {}", rec.state, rec.pid);
    if rec.blocked { flags.push_str("  [BLOCKED]"); }
    if rec.honeypot_suspect { flags.push_str("  [HONEYPOT?]"); }
    if rec.intel_hit { flags.push_str("  [INTEL]"); }
    if rec.policy_violation { flags.push_str("  [POLICY]"); }
    lines_l.push(("STATE", flags, theme::state_color(&rec.state)));

    lines_r.push(("LOCAL", format!("{}:{}", rec.key.local_addr, rec.key.local_port), val));
    lines_r.push(("REMOTE", if rec.key.remote_addr.is_empty() { "\u{2014}".into() }
        else { format!("{}:{}", rec.key.remote_addr, rec.key.remote_port) }, val));
    if !rec.geo.country_code.is_empty() || !rec.geo.city.is_empty() {
        let loc = if rec.geo.country_name.is_empty() { rec.geo.display() }
                  else if rec.geo.city.is_empty() { rec.geo.country_name.clone() }
                  else { format!("{}, {}", rec.geo.city, rec.geo.country_name) };
        lines_r.push(("GEO", loc, val));
    }
    if !rec.geo.asn.is_empty() { lines_r.push(("ORG", rec.geo.asn.clone(), val)); }
    if rec.geo.latitude != 0.0 || rec.geo.longitude != 0.0 {
        lines_r.push(("COORDS", format!("{:.4}, {:.4}", rec.geo.latitude, rec.geo.longitude),
            egui::Color32::from_rgb(110, 150, 110)));
    }
    if rec.tx_bytes > 0 || rec.rx_bytes > 0 {
        lines_r.push(("BYTES", format!("\u{2191} {}   \u{2193} {}", human_bytes(rec.tx_bytes), human_bytes(rec.rx_bytes)), val));
    }

    let draw = |x: f32, lines: &[(&str, String, egui::Color32)]| {
        for (i, (k, v, c)) in lines.iter().enumerate() {
            let y = r.top() + 10.0 + i as f32 * line_h;
            p.text(egui::pos2(x, y), egui::Align2::LEFT_TOP, *k, egui::FontId::monospace(fs), lbl);
            let g = grid::elided(p, v, *c, fs, col_w - 80.0);
            p.galley(egui::pos2(x + 72.0, y), g, *c);
        }
    };
    draw(r.left() + 16.0, &lines_l);
    draw(r.left() + 24.0 + col_w, &lines_r);
    let ev_top = r.top() + 10.0 + lines_l.len().max(lines_r.len()) as f32 * line_h + 8.0;
    paint_evidence(p, egui::pos2(r.left() + 16.0, ev_top), r.width() - 32.0, rec);
    p.text(egui::pos2(r.left() + 16.0, r.bottom() - 8.0), egui::Align2::LEFT_BOTTOM,
        "[Space] / double-click collapse  \u{2502}  [f] FOE  [g] FRIEND  [x] Kick+Block  \u{2502}  right-click for actions",
        egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(85, 78, 52));
}

/// The evidence ledger (INTELLIGENCE_BATCH2 C1): a one-line verdict, a
/// balance bar (facts that explain it grow right in green, facts against it
/// grow left in red, the tick is the net score) and the strongest reasons in
/// plain words, two columns.
fn paint_evidence(p: &egui::Painter, at: egui::Pos2, width: f32, rec: &ConnectionRecord) {
    let ev = &rec.evidence;
    let fs = theme::FS_SM;
    p.text(at, egui::Align2::LEFT_TOP, "WHY", egui::FontId::monospace(fs), theme::COLOR_TEXT_DIM);
    let x0 = at.x + 72.0;
    if !ev.assessed {
        p.text(egui::pos2(x0, at.y), egui::Align2::LEFT_TOP, "gathering evidence\u{2026}",
            egui::FontId::monospace(fs), theme::COLOR_TEXT_DIM);
        return;
    }
    let routine = rec.classification == Classification::Unknown && ev.routine;
    let (word, col) = match rec.classification {
        Classification::Foe => ("FOE", theme::COLOR_FOE),
        Classification::Friend => ("FRIEND", theme::COLOR_FRIEND),
        Classification::Unknown if routine => ("ROUTINE \u{2014} every fact explains it", theme::COLOR_ROUTINE),
        Classification::Unknown if !ev.settled => ("UNKNOWN \u{2014} still gathering facts", theme::COLOR_UNKNOWN),
        Classification::Unknown => ("UNKNOWN \u{2014} not every fact explains it", theme::COLOR_UNKNOWN),
    };
    let head = format!("{}   score {:+}   confidence {}%", word, ev.score, ev.confidence);
    p.text(egui::pos2(x0, at.y), egui::Align2::LEFT_TOP, head, egui::FontId::monospace(fs), col);

    // Balance bar.
    let bar_w = (width - 72.0).clamp(160.0, 320.0);
    let bar = egui::Rect::from_min_size(egui::pos2(x0, at.y + 16.0), egui::vec2(bar_w, 7.0));
    p.rect_filled(bar, 2.0, egui::Color32::from_rgb(26, 24, 16));
    let mid = bar.center().x;
    let half = bar_w / 2.0;
    let (mut right, mut left) = (mid, mid);
    for (k, f) in ev.factors.iter().enumerate() {
        if f.weight == 0 { continue; }
        let w = (f.weight.unsigned_abs() as f32 / 100.0 * half).max(2.0);
        // Alternate brightness so adjacent facts read as separate segments.
        let a = if k % 2 == 0 { 230 } else { 170 };
        if f.weight > 0 {
            let x1 = (right + w).min(bar.right());
            if x1 > right {
                let c = theme::EVIDENCE_POS;
                p.rect_filled(egui::Rect::from_min_max(egui::pos2(right, bar.top()), egui::pos2(x1, bar.bottom())),
                    0.0, egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a));
                right = x1;
            }
        } else {
            let x1 = (left - w).max(bar.left());
            if x1 < left {
                let c = theme::EVIDENCE_NEG;
                p.rect_filled(egui::Rect::from_min_max(egui::pos2(x1, bar.top()), egui::pos2(left, bar.bottom())),
                    0.0, egui::Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a));
                left = x1;
            }
        }
    }
    p.vline(mid, bar.top() - 2.0..=bar.bottom() + 2.0, egui::Stroke::new(1.0_f32, theme::COLOR_TEXT_DIM));
    let net_x = (mid + ev.score as f32 / 100.0 * half).clamp(bar.left(), bar.right());
    p.vline(net_x, bar.top() - 3.0..=bar.bottom() + 3.0, egui::Stroke::new(2.0_f32, theme::COLOR_GOLD_BRIGHT));

    // Strongest reasons, two columns of three.
    let col_w = ((width - 72.0) / 2.0).max(180.0);
    for (k, f) in ev.top(6).iter().enumerate() {
        let (cx, row) = (x0 + (k / 3) as f32 * col_w, (k % 3) as f32);
        let y = bar.bottom() + 6.0 + row * 14.0;
        let (sign, c) = match f.weight {
            w if w > 0 => (format!("+{:<3}", w), theme::EVIDENCE_POS),
            w if w < 0 => (format!("{:<4}", w), theme::EVIDENCE_NEG),
            _ => ("\u{00B7}   ".to_string(), theme::COLOR_TEXT_DIM),
        };
        p.text(egui::pos2(cx, y), egui::Align2::LEFT_TOP, sign, egui::FontId::monospace(theme::FS_XS), c);
        let g = grid::elided(p, &f.text, theme::COLOR_TEXT, theme::FS_XS, col_w - 40.0);
        p.galley(egui::pos2(cx + 32.0, y), g, theme::COLOR_TEXT);
    }
}

fn human_bytes(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut u = 0;
    while v >= 1024.0 && u < U.len() - 1 { v /= 1024.0; u += 1; }
    if u == 0 { format!("{} B", b) } else { format!("{:.1} {}", v, U[u]) }
}

/// Full per-connection context menu (shared by every cell of the row).
fn row_menu(ui: &mut egui::Ui, rec: &ConnectionRecord, frozen: bool, actions: &mut Vec<TableAction>) {
    let ip = rec.key.remote_addr.clone();
    let has_ip = !ip.is_empty();
    ui.label(egui::RichText::new(if has_ip { ip.as_str() } else { rec.process_name.as_str() })
        .monospace().size(theme::FS_SM).color(theme::COLOR_GOLD_BRIGHT));
    ui.separator();
    // Plain-language first: what this row's verdict and state mean.
    let verdict = crate::core::field_guide::for_classification(rec.classification);
    if ui.button(format!("\u{1F4D6} Explain: {}", verdict.term)).on_hover_text(verdict.plain).clicked() {
        actions.push(TableAction::Explain(verdict.id));
        ui.close_menu();
    }
    if let Some(st) = crate::core::field_guide::for_state(&rec.state) {
        if ui.button(format!("\u{1F4D6} Explain state: {}", st.term)).on_hover_text(st.plain).clicked() {
            actions.push(TableAction::Explain(st.id));
            ui.close_menu();
        }
    }
    if let Some(pe) = crate::core::field_guide::for_process(&rec.process_name) {
        if ui.button(format!("\u{1F4D6} About this program: {}", pe.name)).on_hover_text(pe.plain).clicked() {
            actions.push(TableAction::Explain(pe.id));
            ui.close_menu();
        }
    }
    ui.separator();
    let mut item = |ui: &mut egui::Ui, enabled: bool, label: &str, a: TableAction| {
        if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
            actions.push(a);
            ui.close_menu();
        }
    };
    item(ui, has_ip, "\u{2714} Mark FRIEND", TableAction::MarkFriend(ip.clone()));
    item(ui, has_ip, "\u{2716} Mark FOE", TableAction::MarkFoe(ip.clone()));
    item(ui, has_ip, "\u{2753} Mark UNKNOWN", TableAction::MarkUnknown(ip.clone()));
    ui.separator();
    item(ui, has_ip, "\u{1F50D} Inspect", TableAction::Inspect(ip.clone(), rec.process_name.clone()));
    if rec.pid > 4 && !rec.process_name.starts_with('<') {
        item(ui, true, &format!("\u{1F4C1} Save a case file about {}", rec.process_name),
            TableAction::CaseFile(rec.process_name.clone()));
    }
    item(ui, has_ip, "\u{1F4CB} Copy IP", TableAction::CopyIP(ip.clone()));
    item(ui, has_ip, "\u{1F30D} Resolve GEO", TableAction::ResolveGeo(ip.clone()));
    item(ui, has_ip, "[H] Honeypot Score", TableAction::CheckHoneypot(ip.clone()));
    ui.separator();
    item(ui, true, "\u{26A1} Kick Connection", TableAction::KickConnection(rec.key.clone()));
    item(ui, has_ip, "\u{1F6AB} Block IP", TableAction::BlockIP(ip.clone()));
    // Zero-Trust workbench: build the process's egress allowlist in place.
    // Real apps only: PID 0 (System Idle / TIME_WAIT) and 4 (kernel) excluded.
    let named = rec.pid > 4 && !rec.process_name.is_empty() && !rec.process_name.starts_with('<');
    if has_ip && named && !crate::utils::net::is_local_ip(&ip) {
        item(ui, true, &format!("\u{1F6E1} Zero-Trust: allow {} for {}", ip, rec.process_name),
            TableAction::ZtAllow(rec.process_name.clone(), ip.clone(), rec.key.remote_port));
    }
    item(ui, has_ip, "Unblock IP", TableAction::UnblockIP(ip.clone()));
    item(ui, has_ip, "\u{26A1}+\u{1F6AB} Kick & Block", TableAction::KickAndBlock(rec.key.clone()));
    // FREEZE / THAW (A1): pause the program + cut it off; reversible.
    if named && !crate::core::action_center::is_protected_process(&rec.process_name) {
        ui.separator();
        if frozen {
            item(ui, true, &format!("\u{2744} Thaw {}", rec.process_name), TableAction::Thaw(rec.pid));
        } else {
            item(ui, true, &format!("\u{2744} Freeze {} (30 min)", rec.process_name),
                TableAction::Freeze(rec.pid, rec.process_name.clone(), rec.process_path.clone()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_ci_matches_case_insensitively() {
        assert!(contains_ci("Chrome.EXE", "chrome"));
        assert!(contains_ci("svchost.exe", "host"));
        assert!(!contains_ci("svc", "svchost"));
        assert!(contains_ci("Zürich", "zü"));
        assert!(contains_ci("anything", ""));
    }

    #[test]
    fn ci_cmp_orders_ignoring_case() {
        assert_eq!(ci_cmp("Alpha", "alpha"), std::cmp::Ordering::Equal);
        assert_eq!(ci_cmp("alpha", "Beta"), std::cmp::Ordering::Less);
    }

    fn rec(name: &str, path: &str, pid: u32, remote: &str, lport: u16, proto: &str) -> ConnectionRecord {
        ConnectionRecord {
            key: ConnectionKey { protocol: proto.into(), local_addr: "10.0.0.2".into(), local_port: lport,
                                 remote_addr: remote.into(), remote_port: if remote.is_empty() { 0 } else { 443 } },
            pid, state: if proto == "UDP" { "UDP".into() } else { "ESTABLISHED".into() },
            classification: Classification::Unknown, process_name: name.into(),
            process_path: path.into(), parent_process_name: String::new(),
            geo: crate::core::models::GeoInfo::default(), first_seen: 1000.0 + lport as f64, last_seen: 1000.0,
            blocked: false, honeypot_suspect: false, intel_hit: false, policy_violation: false,
            signed: true, sig_pending: false, signer: String::new(), spawn_chain: Vec::new(),
            tx_bytes: 0, rx_bytes: 0, inbound: false,
            verdict_reason: String::new(), habit: Default::default(), evidence: Default::default(),
            intent: Default::default(),
        }
    }

    #[test]
    fn stems_ignore_case_and_extension() {
        assert_eq!(program_stem("Chrome.EXE"), "chrome");
        assert_eq!(program_stem("svchost.exe"), "svchost");
        assert_eq!(program_stem("System"), "system");
        assert_eq!(program_stem(".exe"), ".exe");
    }

    #[test]
    fn install_roots_name_the_product_folder() {
        assert_eq!(install_root(r"C:\Program Files\Google\Chrome\Application\chrome.exe").as_deref(), Some(r"pf\google"));
        assert_eq!(install_root(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\1\msedgewebview2.exe").as_deref(),
                   Some(r"pf\microsoft"));
        assert_eq!(install_root(r"C:\Program Files\Common Files\Vendor\x.exe").as_deref(), Some(r"pf\vendor"));
        assert_eq!(install_root(r"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.2_x64__8wek\wt.exe").as_deref(),
                   Some(r"pkg\microsoft.windowsterminal"));
        assert_eq!(install_root(r"C:\Users\a\AppData\Local\Packages\Claude_pzs8\LocalCache\Roaming\Claude\claude.exe").as_deref(),
                   Some(r"pkg\claude"));
        assert_eq!(install_root(r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe").as_deref(),
                   Some(r"up\microsoft vs code"));
        assert_eq!(install_root(r"C:\Users\a\AppData\Local\imput\Helium\Application\chrome.exe").as_deref(), Some(r"ad\imput"));
        assert_eq!(install_root(r"D:\Games\Steam\bin\cef\steamwebhelper.exe").as_deref(), Some(r"d:\games\steam"));
        // Folders that say nothing about the product never fold.
        assert_eq!(install_root(r"C:\Windows\System32\svchost.exe"), None);
        assert_eq!(install_root(r"C:\Users\a\AppData\Local\Temp\x\setup.exe"), None);
        assert_eq!(install_root(r"C:\Users\a\Downloads\tool.exe"), None);
        assert_eq!(install_root(""), None);
        assert_eq!(install_root("chrome.exe"), None);
    }

    #[test]
    fn families_fold_only_same_folder_whole_prefixes() {
        let mut roots: HashMap<String, HashSet<String>> = HashMap::new();
        let mut put = |stem: &str, root: Option<&str>| {
            let e = roots.entry(stem.to_string()).or_default();
            if let Some(r) = root { e.insert(r.to_string()); }
        };
        put("chrome", Some(r"pf\google"));
        put("chrome_crashpad_handler", Some(r"pf\google"));
        put("msedge", Some(r"pf\microsoft"));
        put("msedgewebview2", Some(r"pf\microsoft"));
        put("steam", Some(r"d:\games\steam"));
        put("steamwebhelper", Some(r"d:\games\steam"));
        put("steamwebhelperx", Some(r"d:\games\steam"));
        // A lookalike from another folder never joins by name alone.
        put("chromeupdate", Some(r"ad\evil"));
        // Too-short prefixes and Windows' folder never fold.
        put("wsl", Some(r"pf\wsl"));
        put("wslhost", Some(r"pf\wsl"));
        put("svchost", None);
        put("svchostx", None);
        let f = fold_families(&roots);
        assert_eq!(f.get("chrome_crashpad_handler").map(String::as_str), Some("chrome"));
        assert_eq!(f.get("msedgewebview2").map(String::as_str), Some("msedge"));
        assert_eq!(f.get("steamwebhelper").map(String::as_str), Some("steam"));
        assert_eq!(f.get("steamwebhelperx").map(String::as_str), Some("steam"), "chains resolve to the root");
        assert!(!f.contains_key("chromeupdate"));
        assert!(!f.contains_key("wslhost"));
        assert!(!f.contains_key("svchostx"));
        assert!(!f.contains_key("chrome"));
    }

    #[test]
    fn grouping_folds_quiet_programs_and_keeps_order() {
        let recs = vec![
            rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 7800, "", 1900, "UDP"),
            rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 7800, "", 1901, "UDP"),
            rec("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", 10, "1.1.1.1", 50001, "TCP"),
            rec("chrome_crashpad_handler.exe", r"C:\Program Files\Google\Chrome\Application\x\chrome_crashpad_handler.exe",
                11, "2.2.2.2", 50002, "TCP"),
            rec("Code.exe", r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe", 12, "3.3.3.3", 50003, "TCP"),
            rec("<exited>", "", 13, "4.4.4.4", 50004, "TCP"),
            rec("PID:99", "", 99, "5.5.5.5", 50005, "TCP"),
        ];
        let mut t = ConnectionTable::new();
        assert!(t.grouping, "grouped by default");
        let order = t.display_order(&recs);
        let (items, groups) = t.build_items(&recs, &order, &HashSet::new());
        let find = |k: &str| groups.iter().find(|g| g.key == k).expect(k);
        // Chrome + its helper: one family, title = the main program, open
        // (its connections are unexplained UNKNOWNs).
        let chrome = find("chrome");
        assert_eq!(chrome.members.len(), 2);
        assert_eq!(chrome.title, "chrome.exe");
        assert_eq!(chrome.names.len(), 2);
        assert!(!chrome.collapsed);
        assert_eq!(chrome.unexplained, 2);
        assert_eq!(chrome.dests.len(), 2);
        // svchost: only open ports → LISTENING, folded automatically.
        let svc = find("svchost");
        assert_eq!(svc.worst, 5);
        assert!(svc.collapsed);
        assert_eq!(svc.listening, 2);
        // Both placeholders share one group.
        let un = find(UNIDENTIFIED_KEY);
        assert_eq!(un.members.len(), 2);
        assert_eq!(un.title, "unidentified");
        // A lone connection is just its row, no header.
        let code = find("code");
        assert_eq!(code.members.len(), 1);
        assert!(!items.iter().any(|it| matches!(it, Item::Group(g) if groups[*g].key == "code")));
        // Folded svchost shows its header but no rows.
        let svc_rows = items.iter().filter(|it| matches!(it, Item::Row(i, _) if recs[*i].process_name == "svchost.exe")).count();
        assert_eq!(svc_rows, 0);
        // Attention order: an unexplained program's group comes before the
        // folded listeners.
        let pos = |k: &str| items.iter().position(|it| matches!(it, Item::Group(g) if groups[*g].key == k)).unwrap();
        assert!(pos("chrome") < pos("svchost"));
        // The user's own choice wins over the automatic fold.
        t.set_folded("svchost", false);
        let (items, groups) = t.build_items(&recs, &order, &HashSet::new());
        let svc_rows: Vec<Option<bool>> = items.iter().filter_map(|it| match it {
            Item::Row(i, tree) if recs[*i].process_name == "svchost.exe" => Some(*tree), _ => None }).collect();
        assert_eq!(svc_rows, vec![Some(false), Some(true)], "tree marks the last member");
        assert!(!groups.iter().find(|g| g.key == "svchost").unwrap().collapsed);
        // Ungrouped: plain rows only.
        t.grouping = false;
        let (items, groups) = t.build_items(&recs, &order, &HashSet::new());
        assert!(groups.is_empty());
        assert_eq!(items.len(), recs.len());
    }

    #[test]
    fn unnamed_service_processes_group_by_service_and_kernel_is_never_unsigned() {
        let mut recs = vec![
            rec("<exited>", "", 7800, "", 1900, "UDP"),
            rec("<exited>", "", 7800, "", 1901, "UDP"),
            rec("<exited>", "", 13, "4.4.4.4", 50004, "TCP"),
            rec("<exited>", "", 14, "4.4.4.5", 50005, "TCP"),
            rec("System", "ntoskrnl.exe", 4, "", 445, "TCP"),
        ];
        recs[4].signed = false;
        let mut t = ConnectionTable::new();
        t.services.insert(7800, SvcInfo::from_services(&[crate::core::services::Service {
            name: "SSDPSRV".into(), display: "SSDP Discovery".into() }]));
        let order = t.display_order(&recs);
        let (_, groups) = t.build_items(&recs, &order, &HashSet::new());
        let svc = groups.iter().find(|g| g.key == SERVICES_KEY).expect("services group");
        assert_eq!((svc.title.as_str(), svc.members.len(), svc.services), ("service hosts", 2, 1));
        assert_eq!(groups.iter().find(|g| g.key == UNIDENTIFIED_KEY).unwrap().members.len(), 2);
        assert!(!unsigned_file(&recs[4]), "PID 4's bare ntoskrnl.exe is not a file to judge");
        let mut r = rec("x.exe", r"C:\Users\a\Downloads\x.exe", 50, "1.2.3.4", 1, "TCP");
        r.signed = false;
        assert!(unsigned_file(&r));
        r.sig_pending = true;
        assert!(!unsigned_file(&r), "still verifying is not unsigned");
    }

    /// Drive the real table through egui with key presses (headless).
    #[test]
    fn keyboard_walks_programs_and_folds_them() {
        let recs = vec![
            rec("chrome.exe", r"C:\Program Files\Google\Chrome\Application\chrome.exe", 10, "1.1.1.1", 50001, "TCP"),
            rec("chrome_crashpad_handler.exe", r"C:\Program Files\Google\Chrome\Application\x\chrome_crashpad_handler.exe",
                11, "2.2.2.2", 50002, "TCP"),
            rec("Code.exe", r"C:\Users\a\AppData\Local\Programs\Microsoft VS Code\Code.exe", 12, "3.3.3.3", 50003, "TCP"),
            rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 7800, "", 1900, "UDP"),
            rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 7800, "", 1901, "UDP"),
        ];
        let ctx = egui::Context::default();
        let mut t = ConnectionTable::new();
        let (spark, frozen) = (HashMap::new(), HashSet::new());
        let frame = |t: &mut ConnectionTable, keys: &[egui::Key]| {
            let events = keys.iter().map(|&key| egui::Event::Key {
                key, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE,
            }).collect();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 900.0))),
                events, ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| t.show(ui, &recs, &spark, &frozen));
            });
        };
        frame(&mut t, &[]);
        // Display: Code (lone row) · ▼ chrome (2) · ▶ svchost (folded listeners).
        frame(&mut t, &[egui::Key::J]);
        assert_eq!(t.selected.as_ref().map(|k| k.local_port), Some(50003), "first row");
        frame(&mut t, &[egui::Key::ArrowDown]);
        assert_eq!(t.selected_group.as_deref(), Some("chrome"), "then the chrome header");
        assert!(t.selected.is_none());
        frame(&mut t, &[egui::Key::ArrowLeft]);
        assert_eq!(t.group_state.get("chrome"), Some(&true), "\u{2190} folds it");
        frame(&mut t, &[egui::Key::J]);
        assert_eq!(t.selected_group.as_deref(), Some("svchost"), "folded rows are skipped");
        frame(&mut t, &[egui::Key::L]);
        assert_eq!(t.group_state.get("svchost"), Some(&false), "l unfolds");
        frame(&mut t, &[egui::Key::ArrowRight]);
        assert_eq!(t.selected.as_ref().map(|k| k.local_port), Some(1901), "\u{2192} again steps into it");
        frame(&mut t, &[egui::Key::Space]);
        assert!(t.expanded.iter().any(|k| k.local_port == 1901), "Space opens the connection's detail");
        frame(&mut t, &[egui::Key::H]);
        assert_eq!(t.group_state.get("svchost"), Some(&true), "h folds the program you're in");
        assert_eq!(t.selected_group.as_deref(), Some("svchost"), "and its header takes the selection");
        frame(&mut t, &[egui::Key::K]);
        frame(&mut t, &[egui::Key::Enter]);
        assert_eq!(t.selected_group.as_deref(), Some("chrome"));
        assert_eq!(t.group_state.get("chrome"), Some(&false), "Enter toggles a header");
        // Marks and kicks act on connections only, never on a whole program.
        frame(&mut t, &[egui::Key::F, egui::Key::X]);
        assert!(t.take_actions().is_empty());
    }

    #[test]
    fn fold_choices_are_bounded() {
        let mut t = ConnectionTable::new();
        for k in 0..(MAX_GROUP_STATE + 40) { t.set_folded(&format!("p{}", k), true); }
        assert!(t.group_state.len() <= MAX_GROUP_STATE);
        assert!(t.group_state.contains_key(&format!("p{}", MAX_GROUP_STATE + 39)), "latest choice kept");
    }

    #[test]
    fn search_finds_the_service_a_svchost_runs() {
        let recs = vec![rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 7800, "", 1900, "UDP"),
                        rec("svchost.exe", r"C:\Windows\System32\svchost.exe", 900, "", 135, "TCP")];
        let mut t = ConnectionTable::new();
        t.services.insert(7800, SvcInfo::from_services(&[crate::core::services::Service {
            name: "SSDPSRV".into(), display: "SSDP Discovery".into() }]));
        t.search = "ssdp".into();
        let order = t.display_order(&recs);
        assert_eq!(order, vec![0]);
        assert_eq!(t.services[&7800].label, "SSDP Discovery");
        assert_eq!(t.services[&7800].full, "SSDP Discovery (SSDPSRV)");
    }
}
