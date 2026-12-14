//! Connection table — the MONITOR's list (board C).
//!
//! One header per program (or per network owner, or none at all), its
//! connections under it, a verdict pill on every line, and only the columns
//! the user picked. Right-click any line for its actions; the same actions
//! have keys (F freeze, E explain, B block, T trust, K kick, Enter inspect).

use std::collections::{HashSet, HashMap, VecDeque};

use eframe::egui;

use crate::core::models::{Classification, ConnectionKey, ConnectionRecord};
use crate::ui::grid::{self, DataGrid, GridColumn, RowCtx};
use crate::ui::icons::ProgramIcons;
use crate::ui::theme;

// ── Column definitions ─────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Column {
    Status,
    /// The program, then who it talks to (host name and address).
    Program,
    /// The network that owns the other end (its kind, owner and country).
    Who,
    Port,
    Local,
    State,
    Data,
    Age,
    Country,
    PID,
    Spark,
}

impl Column {
    pub fn label(self) -> &'static str {
        match self {
            Self::Status  => "Verdict",
            Self::Program => "Program \u{00B7} remote",
            Self::Who     => "Who runs it",
            Self::Port    => "Port",
            Self::Local   => "Local",
            Self::State   => "State",
            Self::Data    => "Data \u{2191} / \u{2193}",
            Self::Age     => "Age",
            Self::Country => "Country",
            Self::PID     => "PID",
            Self::Spark   => "Activity",
        }
    }

    /// Header tooltip — the Field Guide's plain sentence for the column's
    /// term, so the table and the GUIDE tab never explain things differently.
    pub fn tooltip(self) -> &'static str {
        let guide = |id: &str, fallback: &'static str| {
            crate::core::field_guide::get(id).map(|e| e.plain).unwrap_or(fallback)
        };
        match self {
            Self::Status  => guide("verdict", "Connection classification: FRIEND, FOE, or UNKNOWN"),
            Self::Program => "The program, then the other end: its host name (when your DNS server knows one) and address",
            Self::Who     => guide("asn", "The network that owns the other end: its kind, owner and country"),
            Self::Port    => guide("port", "The other end's port"),
            Self::Local   => "This computer's own address and port for the connection",
            Self::State   => guide("state", "Whether the connection is open, opening, closing or listening"),
            Self::Data    => "Sent \u{2191} / received \u{2193} so far (needs the network telemetry; \u{2014} when there is none)",
            Self::Age     => "How long the connection has been open",
            Self::Country => guide("geo", "Where the other end is, from the offline location database"),
            Self::PID     => guide("process", "Process ID of the owning process"),
            Self::Spark   => "How often this program opened connections over the last minute (10 s buckets)",
        }
    }

    pub fn all() -> &'static [Column] {
        &[
            Column::Status, Column::Program, Column::Who, Column::Port, Column::Local,
            Column::State, Column::Data, Column::Age, Column::Country, Column::PID, Column::Spark,
        ]
    }

    /// The columns board C shows; the rest are one click away in the chooser.
    pub fn defaults() -> Vec<Column> {
        vec![Column::Status, Column::Program, Column::Who, Column::Port, Column::State, Column::Data, Column::Age]
    }

    /// Without the verdict and the program a row says nothing: always shown.
    pub fn required(self) -> bool { matches!(self, Column::Status | Column::Program) }

    /// Stable tag for the saved session.
    pub fn tag(self) -> &'static str {
        match self {
            Self::Status => "verdict", Self::Program => "program", Self::Who => "who", Self::Port => "port",
            Self::Local => "local", Self::State => "state", Self::Data => "data", Self::Age => "age",
            Self::Country => "country", Self::PID => "pid", Self::Spark => "activity",
        }
    }

    pub fn from_tag(t: &str) -> Option<Self> {
        Column::all().iter().copied().find(|c| c.tag() == t)
    }

    /// (minimum width, share of the spare width, right-aligned) — board C's
    /// grid: 118 px verdict, 1.7 : 1.3 program and owner, fixed numbers.
    fn layout(self) -> (f32, f32, bool) {
        match self {
            Column::Status  => (118.0, 0.0, false),
            Column::Program => (190.0, 1.7, false),
            Column::Who     => (150.0, 1.3, false),
            Column::Port    => (70.0, 0.0, false),
            Column::Local   => (150.0, 0.4, false),
            Column::State   => (104.0, 0.0, false),
            Column::Data    => (124.0, 0.0, true),
            Column::Age     => (60.0, 0.0, true),
            Column::Country => (96.0, 0.3, false),
            Column::PID     => (64.0, 0.0, true),
            Column::Spark   => (64.0, 0.0, false),
        }
    }
}

/// An UNKNOWN connection whose evidence nets this or worse (say, unsigned +
/// a Temp folder + a clockwork check-in) is not "just information".
pub const WORTH_A_LOOK_SCORE: i16 = -40;
pub const WORTH_A_LOOK: &str = "Worth a look \u{2014} nothing proves it's bad, but the facts below count against it.";

/// Put `cols` in the canonical order, with the required ones present.
pub fn normalize_columns(cols: &[Column]) -> Vec<Column> {
    Column::all().iter().copied().filter(|c| c.required() || cols.contains(c)).collect()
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

// ── Grouping ───────────────────────────────────────────────────────

/// How the MONITOR folds its rows (board C: Program / Remote / None).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupBy {
    /// One header per program (similar names from one install folder fold together).
    Program,
    /// One header per network owner (the AS name; the address when unknown).
    Remote,
    /// One row per connection.
    None,
}

impl GroupBy {
    pub fn tag(self) -> &'static str {
        match self { GroupBy::Program => "program", GroupBy::Remote => "remote", GroupBy::None => "none" }
    }
    pub fn from_tag(t: &str) -> Self {
        match t { "remote" => GroupBy::Remote, "none" => GroupBy::None, _ => GroupBy::Program }
    }
    /// Words for the status bar ("grouped by program").
    pub fn words(self) -> &'static str {
        match self {
            GroupBy::Program => "grouped by program",
            GroupBy::Remote => "grouped by who runs the other end",
            GroupBy::None => "one row per connection",
        }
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
    /// Trust this program while its file and signer stay the same — or stop
    /// trusting it if you already do (name).
    ToggleTrust(String),
    /// Ask before blocking an address (the confirm names what else uses it).
    AskBlock(String),
    /// Ask before blocking every connection of a program (name).
    AskBlockProgram(String),
    /// Show the connection log filtered to this text.
    FindInLog(String),
    /// Show this file in Explorer.
    OpenFile(String),
    /// An action that needs Administrator was asked for without it.
    NeedsAdmin(&'static str),
}

// ── Filter state ───────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterMode {
    All,
    /// FRIEND conversations (board C's Friend chip).
    FriendsOnly,
    FoesOnly,
    /// Every UNKNOWN verdict (kept for saved presets).
    UnknownOnly,
    IntelHits,
    PolicyViolations,
    /// UNKNOWN that the evidence fully explains (INTELLIGENCE_BATCH2 C2).
    Routine,
    /// UNKNOWN conversations the evidence does NOT explain — board C's
    /// Unknown chip: the ones worth a look.
    Unexplained,
    /// Open doors and sockets with no other end (board C's Listening chip).
    Listening,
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
            Self::Listening        => "LISTENING",
        }
    }

    /// The chips (Foe · Unknown · Routine · Friend · Listening) split the
    /// connections by `attention_rank`, so every row is counted exactly once.
    pub fn matches(self, rec: &ConnectionRecord) -> bool {
        use crate::core::models::Classification;
        match self {
            Self::All              => true,
            Self::FriendsOnly      => attention_rank(rec) == 4,
            Self::FoesOnly         => rec.classification == Classification::Foe,
            Self::UnknownOnly      => rec.classification == Classification::Unknown,
            Self::IntelHits        => rec.intel_hit,
            Self::PolicyViolations => rec.policy_violation,
            Self::Routine          => attention_rank(rec) == 3,
            Self::Unexplained      => matches!(attention_rank(rec), 1 | 2),
            Self::Listening        => attention_rank(rec) == 5,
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
            Self::Listening        => "listening",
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
            "listening" => Self::Listening,
            _         => Self::All,
        }
    }
}

// ── Search ─────────────────────────────────────────────────────────

/// The search box, parsed: `proc:` `port:` `cc:` `org:` tokens and free
/// words. Every token must match (AND); words match anywhere.
#[derive(Debug, Default, PartialEq)]
pub struct Query {
    procs: Vec<String>,
    ports: Vec<u16>,
    ccs:   Vec<String>,
    orgs:  Vec<String>,
    words: Vec<String>,
}

impl Query {
    pub fn parse(s: &str) -> Self {
        let mut q = Query::default();
        for tok in s.split_whitespace() {
            let lower = tok.to_lowercase();
            let (key, val) = match lower.split_once(':') {
                Some((k, v)) if matches!(k, "proc" | "port" | "cc" | "org") => (k.to_string(), v.to_string()),
                _ => (String::new(), lower.clone()),
            };
            if val.is_empty() { continue; }
            match key.as_str() {
                "proc" => q.procs.push(val),
                // A port that isn't a number can match nothing.
                "port" => q.ports.push(val.parse().unwrap_or(0)),
                "cc"   => q.ccs.push(val),
                "org"  => q.orgs.push(val),
                _      => q.words.push(val),
            }
        }
        q
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty() && self.ports.is_empty() && self.ccs.is_empty() && self.orgs.is_empty() && self.words.is_empty()
    }
}

// ── ConnectionTable ────────────────────────────────────────────────

/// Row heights for the virtualized grid.
const ROW_H: f32 = 25.0;
const GROUP_H: f32 = 30.0;
const DETAIL_H: f32 = 222.0;
const HINT_H: f32 = 46.0;
/// Program tile / icon size in a header (board C: 18 px).
const TILE: f32 = 18.0;
/// Text inset inside a cell (board C: 10 px).
const PAD: f32 = 10.0;
/// Bound on remembered fold choices (persisted with the session).
const MAX_GROUP_STATE: usize = 256;
/// Group key shared by every connection Windows won't name.
const UNIDENTIFIED_KEY: &str = "\u{1}unidentified";
/// Unnamed processes the Service Control Manager says run a service — named
/// by what they do, even without Administrator.
const SERVICES_KEY: &str = "\u{1}services";
/// Grouped by the other end: open doors (no other end) …
const LISTEN_KEY: &str = "\u{1}listening";
/// … and conversations inside your own network.
const LAN_KEY: &str = "\u{1}lan";

/// One entry in the rendered display list (group headers and inline detail
/// panels interleave with data rows, so the grid sees a flat list).
enum Item {
    Group(usize),  // index into the frame's groups
    /// A data row; `tree` = drawn under a group header (Some(last member?)).
    Row(usize, Option<bool>),
    Detail(usize), // expanded detail panel for a record
    /// The key line under the last row.
    Hint,
}

/// A program's connections folded under one header, with the aggregate the
/// header shows (INTELLIGENCE_BATCH2 G5, inline): the grouped MONITOR reads as
/// a list of programs — what each is doing, how much, and whether any of it
/// needs a look — and opens into the connections themselves.
struct Group {
    key:        String,
    title:      String,
    /// Keyed by the other end (GroupBy::Remote), not by program.
    remote:     bool,
    /// Distinct member names (title first) — more than one when similar names
    /// from the same install folder fold together ("chrome.exe" + its helpers),
    /// or the programs talking to one owner.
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
    /// The services its rows belong to (known exactly), sorted.
    svc_names:   Vec<String>,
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

/// What the rows need from the app that isn't in the records.
pub struct TableCtx<'a> {
    /// Per-process 10 s activity history.
    pub sparklines: &'a HashMap<String, VecDeque<u32>>,
    pub frozen:     &'a HashSet<u32>,
    /// ip → host name ("" = looked up, no name).
    pub hosts:      &'a HashMap<String, String>,
}

pub struct ConnectionTable {
    pub sort:      SortState,
    pub filter:    FilterMode,
    pub search:    String,
    /// Selected connection, keyed by identity (not row position) so the
    /// selection — and the keyboard actions that act on it — stays on the
    /// same connection when the list re-sorts or rows appear/vanish.
    pub selected:  Option<ConnectionKey>,
    /// Selected group header (grouped view) — exclusive with `selected`.
    pub selected_group: Option<String>,
    /// Inline-expanded connections, keyed by identity for the same reason.
    pub expanded:  HashSet<ConnectionKey>,
    /// Program / Remote / None (persisted).
    pub group_by:  GroupBy,
    /// The columns shown, in canonical order (persisted).
    pub columns:   Vec<Column>,
    /// The user's own fold choices by group key (true = folded). Groups
    /// without one fold automatically when nothing in them needs a look.
    pub group_state: HashMap<String, bool>,
    /// PID → the Windows services it hosts (set by the app when it changes).
    pub services:  HashMap<u32, SvcInfo>,
    /// (PID, UDP?, local port) → the service Windows says owns that socket
    /// (display name; set by the app when it changes).
    pub socket_svcs: HashMap<(u32, bool, u16), String>,
    /// Lower-case program name → when you trusted it (set by the app when it
    /// changes): the menus say "Stop trusting", the headers say since when.
    pub trusted:   HashMap<String, f64>,
    /// Running as Administrator (block and kick need it; the menus say so).
    pub elevated:  bool,
    /// MONITOR is replaying a past moment (G7): the empty view says so.
    pub replaying: bool,
    /// A dialog or the command palette is in front: the table's keys are off
    /// (K, F, T and B used to act on the selected row behind it).
    pub keys_off: bool,
    pub pending_actions: Vec<TableAction>,
    /// Visual-preview hook: expand the first settled public connection.
    pub preview_expand: bool,
    /// Visual-preview hook: unfold every program once.
    pub preview_unfold: bool,
    /// Visual-preview hook: select the first settled public connection and
    /// open it in the inspector (the harness can't click) …
    pub preview_inspect: bool,
    /// …:inspect=<program> — only that program's connection.
    pub preview_inspect_proc: Option<String>,
    /// The view spec replays a moment (`replay=`): the expand / inspect hooks
    /// wait for the replayed rows and open one of those (preview only).
    pub preview_wait_replay: bool,
    /// … and ask to block its address (the confirm dialog).
    pub preview_ask: bool,
    /// Visual-preview hook: draw a connection row's right-click menu.
    pub preview_row_menu: bool,
    /// Visual-preview hook: draw the selected row's explain card (hover).
    pub preview_explain: bool,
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
            group_by: GroupBy::Program,
            columns:  Column::defaults(),
            group_state: HashMap::new(),
            services: HashMap::new(),
            socket_svcs: HashMap::new(),
            trusted:  HashMap::new(),
            elevated: false,
            replaying: false,
            keys_off: false,
            pending_actions: Vec::new(),
            preview_expand: false,
            preview_unfold: false,
            preview_inspect: false,
            preview_inspect_proc: None,
            preview_wait_replay: false,
            preview_ask: false,
            preview_row_menu: false,
            preview_explain: false,
            preview_menu: false,
            scroll_to_sel: false,
            icons: ProgramIcons::new(),
        }
    }

    /// Show or hide a column (the required ones always stay).
    pub fn set_column(&mut self, c: Column, on: bool) {
        let mut cols = self.columns.clone();
        cols.retain(|x| *x != c);
        if on { cols.push(c); }
        self.columns = normalize_columns(&cols);
        if !self.columns.contains(&self.sort.column) { self.sort = SortState::default(); }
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
        if self.group_by == GroupBy::Remote {
            return remote_key(rec);
        }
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
    /// comparators allocate nothing.
    pub fn display_order(&self, records: &[ConnectionRecord], hosts: &HashMap<String, String>) -> Vec<usize> {
        let q = Query::parse(&self.search);
        let mut idx: Vec<usize> = records.iter().enumerate()
            .filter(|(_, r)| self.filter.matches(r))
            .filter(|(_, r)| q.is_empty() || self.query_hit(r, &q, hosts))
            .map(|(i, _)| i)
            .collect();
        let asc = self.sort.ascending;
        let col = self.sort.column;
        idx.sort_by(|&ia, &ib| {
            let (a, b) = (&records[ia], &records[ib]);
            let ord = match col {
                // Attention first (G1): FOE, unexplained, ROUTINE, FRIEND,
                // endpoints — newest first within each.
                Column::Status  => attention_rank(a).cmp(&attention_rank(b))
                    .then_with(|| b.first_seen.partial_cmp(&a.first_seen).unwrap_or(std::cmp::Ordering::Equal)),
                Column::Program | Column::Spark => ci_cmp(&a.process_name, &b.process_name)
                    .then_with(|| a.key.remote_addr.cmp(&b.key.remote_addr)),
                Column::Who     => ci_cmp(crate::core::infra::asn_org(&a.geo.asn), crate::core::infra::asn_org(&b.geo.asn)),
                Column::Port    => a.key.remote_port.cmp(&b.key.remote_port),
                Column::Local   => a.key.local_port.cmp(&b.key.local_port),
                Column::State   => a.state.cmp(&b.state),
                Column::Data    => (b.tx_bytes + b.rx_bytes).cmp(&(a.tx_bytes + a.rx_bytes)),
                Column::Age     => a.first_seen.partial_cmp(&b.first_seen).unwrap_or(std::cmp::Ordering::Equal),
                Column::Country => (&a.geo.country_code, &a.geo.city).cmp(&(&b.geo.country_code, &b.geo.city)),
                Column::PID     => a.pid.cmp(&b.pid),
            };
            // Stable tiebreak so equal keys don't shuffle frame to frame.
            let ord = ord.then_with(|| a.key.local_port.cmp(&b.key.local_port))
                         .then_with(|| a.key.remote_addr.cmp(&b.key.remote_addr));
            if asc { ord } else { ord.reverse() }
        });
        idx
    }

    /// Free text anywhere: program, addresses, host name, state, place,
    /// owner, or the Windows service a program runs.
    fn search_hit(&self, r: &ConnectionRecord, needle: &str, hosts: &HashMap<String, String>) -> bool {
        contains_ci(&r.process_name, needle)
            || r.key.remote_addr.contains(needle)
            || r.key.local_addr.contains(needle)
            || contains_ci(&r.state, needle)
            || contains_ci(&r.geo.country_code, needle)
            || contains_ci(&r.geo.city, needle)
            || contains_ci(&r.geo.country_name, needle)
            || contains_ci(&r.geo.asn, needle)
            || hosts.get(&r.key.remote_addr).map_or(false, |h| contains_ci(h, needle))
            // "ssdp", "dns client", "wuauserv" find the svchost that runs it.
            || self.services.get(&r.pid).map_or(false, |s| s.search.contains(needle))
            || self.socket_svcs.get(&sock_key(r)).map_or(false, |n| contains_ci(n, needle))
    }

    fn query_hit(&self, r: &ConnectionRecord, q: &Query, hosts: &HashMap<String, String>) -> bool {
        q.procs.iter().all(|p| contains_ci(&r.process_name, p))
            && q.ports.iter().all(|&p| p != 0 && (r.key.remote_port == p || r.key.local_port == p))
            && q.ccs.iter().all(|c| r.geo.country_code.eq_ignore_ascii_case(c) || (c.chars().count() > 3 && contains_ci(&r.geo.country_name, c)))
            && q.orgs.iter().all(|o| contains_ci(&r.geo.asn, o))
            && q.words.iter().all(|w| self.search_hit(r, w, hosts))
    }

    /// Filter records by current filter and search state (display order is
    /// not applied — see `display_order`).
    pub fn filter_records<'a>(&self, records: &'a [ConnectionRecord], hosts: &HashMap<String, String>) -> Vec<&'a ConnectionRecord> {
        let q = Query::parse(&self.search);
        records.iter()
            .filter(|r| self.filter.matches(r))
            .filter(|r| q.is_empty() || self.query_hit(r, &q, hosts))
            .collect()
    }

    /// The grid's columns: the fold gutter, then the chosen ones.
    fn grid_columns(&self) -> Vec<GridColumn> {
        let mut v = vec![GridColumn::new("", 36.0, 0.0)];
        v.extend(self.columns.iter().map(|&c| {
            let (min_w, weight, right) = c.layout();
            let g = GridColumn::new(c.label(), min_w, weight).tip(c.tooltip());
            if right { g.right() } else { g }
        }));
        v
    }

    /// Build the frame's display list: plain rows, or (grouped) one header
    /// per program / owner with its connections under it. A group with a
    /// single connection is just its row — a header would only repeat it.
    fn build_items(&self, records: &[ConnectionRecord], order: &[usize], frozen: &HashSet<u32>)
        -> (Vec<Item>, Vec<Group>)
    {
        let mut items: Vec<Item> = Vec::with_capacity(order.len() + 8);
        let mut groups: Vec<Group> = Vec::new();
        if self.group_by == GroupBy::None {
            for &i in order {
                items.push(Item::Row(i, None));
                if self.expanded.contains(&records[i].key) { items.push(Item::Detail(i)); }
            }
            if !items.is_empty() { items.push(Item::Hint); }
            return (items, groups);
        }
        let families = if self.group_by == GroupBy::Program {
            family_map(order.iter().map(|&i| &records[i]))
        } else {
            HashMap::new()
        };
        // Preserve sort order: a group sits where its first member would, so
        // under the default attention sort the group that needs a look
        // comes first.
        let mut gi: HashMap<String, usize> = HashMap::new();
        for &i in order {
            let key = self.group_key_of(&records[i], &families);
            match gi.get(&key) {
                Some(&g) => groups[g].members.push(i),
                None => {
                    gi.insert(key.clone(), groups.len());
                    let mut g = Group::new(key, i);
                    g.remote = self.group_by == GroupBy::Remote;
                    groups.push(g);
                }
            }
        }
        for (g_idx, g) in groups.iter_mut().enumerate() {
            g.summarize(records, &self.services, &self.socket_svcs, frozen);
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
        if !items.is_empty() { items.push(Item::Hint); }
        (items, groups)
    }

    fn item_is_selected(&self, it: &Item, records: &[ConnectionRecord], groups: &[Group]) -> bool {
        match it {
            Item::Group(g) => self.selected_group.as_deref() == Some(groups[*g].key.as_str()),
            Item::Row(i, _) => self.selected.as_ref() == Some(&records[*i].key),
            Item::Detail(_) | Item::Hint => false,
        }
    }

    /// Render the connection table.
    pub fn show(&mut self, ui: &mut egui::Ui, records: &[ConnectionRecord], tc: &TableCtx) {
        let order = self.display_order(records, tc.hosts);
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

        let hooks_ready = !self.preview_wait_replay || self.replaying;
        if self.preview_expand && hooks_ready {
            if let Some(i) = preview_pick(records, &order, self.preview_wait_replay, preview_expandable) {
                self.expanded.insert(records[i].key.clone());
                self.selected = Some(records[i].key.clone());
                if self.group_by != GroupBy::None {
                    // Its group may be folded — open it so the detail shows.
                    let fam = family_map(order.iter().map(|&k| &records[k]));
                    let key = self.group_key_of(&records[i], &fam);
                    self.set_folded(&key, false);
                }
                self.preview_expand = false;
            }
        }

        if self.preview_inspect && hooks_ready {
            let want = self.preview_inspect_proc.clone();
            let of_proc: Vec<usize> = order.iter().copied()
                .filter(|&i| want.as_deref().map_or(true, |p| contains_ci(&records[i].process_name, p))).collect();
            let pick = preview_pick(records, &of_proc, self.preview_wait_replay, |r| {
                r.key.protocol != "UDP" && !r.key.remote_addr.is_empty() && r.evidence.assessed && r.evidence.settled
                    && r.pid > 4 && !r.process_path.is_empty() && !crate::utils::net::is_local_ip(&r.key.remote_addr)
            });
            if let Some(i) = pick {
                let r = &records[i];
                self.selected = Some(r.key.clone());
                if self.group_by != GroupBy::None {
                    let fam = family_map(order.iter().map(|&k| &records[k]));
                    let key = self.group_key_of(r, &fam);
                    self.set_folded(&key, false);
                }
                self.pending_actions.push(TableAction::Inspect(r.key.remote_addr.clone(), r.process_name.clone()));
                if self.preview_ask { self.pending_actions.push(TableAction::AskBlock(r.key.remote_addr.clone())); }
                self.preview_inspect = false;
                self.scroll_to_sel = true;
            }
        }

        // ── Build the display list ─────────────────────────────────
        let (mut items, mut groups) = self.build_items(records, &order, tc.frozen);
        if self.preview_unfold && !groups.is_empty() {
            // Keep unfolding until the service snapshot has landed (it
            // regroups unnamed service processes).
            self.preview_unfold = self.services.is_empty();
            for g in groups.iter().filter(|g| g.members.len() > 1) { self.group_state.insert(g.key.clone(), false); }
            (items, groups) = self.build_items(records, &order, tc.frozen);
        }
        if let Some(k) = &self.selected_group {
            if !items.iter().any(|it| matches!(it, Item::Group(g) if &groups[*g].key == k)) {
                self.selected_group = None;
            }
        }
        if self.keyboard(ui, records, &items, &groups, tc.frozen) {
            (items, groups) = self.build_items(records, &order, tc.frozen);
        }
        let heights: Vec<f32> = items.iter().map(|it| match it {
            Item::Group(_)  => GROUP_H,
            Item::Row(..)   => ROW_H,
            Item::Detail(_) => DETAIL_H,
            Item::Hint      => HINT_H,
        }).collect();

        if order.is_empty() {
            // A filter with nothing in it is explained by the app (board G);
            // only "nothing yet" is said here.
            if records.is_empty() && !self.replaying {
                ui.vertical_centered(|ui| {
                    ui.add_space(30.0);
                    ui.label(egui::RichText::new("WAITING FOR CONNECTIONS\u{2026}").font(theme::mono(theme::FS_MD)).color(theme::COLOR_TEXT_DIM));
                });
            }
            return;
        }

        // ── Render ─────────────────────────────────────────────────
        let cols = self.grid_columns();
        let shown = self.columns.clone();
        // Attention order reads top-down (▾); other columns show their own direction.
        let sort_col = shown.iter().position(|&c| c == self.sort.column).map(|p| p + 1).unwrap_or(1);
        // Data and Age put the largest shown value first when "ascending", so their arrow flips too.
        let sort_asc = if matches!(self.sort.column, Column::Status | Column::Data | Column::Age) { !self.sort.ascending } else { self.sort.ascending };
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
        let socket_svcs = &self.socket_svcs;
        let trusted = &self.trusted;
        let elevated = self.elevated;
        self.icons.drain(ui.ctx());
        let icons = &mut self.icons;
        let icon_px = (TILE * ui.ctx().pixels_per_point()).round() as u32;

        let out = DataGrid::new("conn_table_v3", &cols)
            .sort(sort_col, sort_asc)
            .scroll_to(scroll_to)
            .show(ui, &heights,
                |i| match &items[i] {
                    Item::Group(g)   => hash_of(&("g", &groups[*g].key)),
                    Item::Row(r, _)  => hash_of(&("r", &records[*r].key)),
                    Item::Detail(r)  => hash_of(&("d", &records[*r].key)),
                    Item::Hint       => hash_of(&"hint"),
                },
                |ui, row| {
                    let painter = ui.painter().clone();
                    match &items[row.idx] {
                        Item::Group(gi) => {
                            let g = &groups[*gi];
                            let is_sel = selected_group.as_deref() == Some(g.key.as_str());
                            let icon = if g.icon_path.is_empty() { None } else { icons.get(ui.ctx(), &g.icon_path, icon_px) };
                            let why = group_why(g, records, services, trusted, now);
                            paint_group(&painter, row, &shown, g, is_sel, now, records, tc.sparklines, icon, &why);
                            if row.resp.clicked() {
                                cmds.push(GroupCmd::Fold(g.key.clone(), !g.collapsed));
                                new_selected_group = Some(g.key.clone());
                            }
                            if row.resp.secondary_clicked() { new_selected_group = Some(g.key.clone()); }
                            let resp = row.resp.clone().on_hover_ui(|ui| group_tooltip(ui, g, records, services));
                            resp.context_menu(|ui| group_menu(ui, g, records, tc.frozen, trusted, elevated, &mut cmds, &mut actions));
                        }
                        Item::Row(ri, tree) => {
                            let rec = &records[*ri];
                            let is_sel = selected.as_ref() == Some(&rec.key);
                            // Rows under a program header share its icon; the rest carry their own.
                            let under_program = tree.is_some() && !groups.first().map_or(false, |g| g.remote);
                            let icon = if !under_program && rec.pid > 4 {
                                icons.get(ui.ctx(), &rec.process_path, icon_px)
                            } else {
                                None
                            };
                            let rc = RowLook { tree: *tree, under_program, frozen: tc.frozen.contains(&rec.pid),
                                               svc: row_service(services.get(&rec.pid), socket_svcs.get(&sock_key(rec))),
                                               icon, host: tc.hosts.get(&rec.key.remote_addr) };
                            paint_row(&painter, row, &shown, rec, is_sel, now, tc.sparklines, &rc);
                            if row.resp.clicked() {
                                new_selected = Some(rec.key.clone());
                                // One click: select it and open it in the docked inspector.
                                if !rec.key.remote_addr.is_empty() && rec.key.protocol != "UDP" {
                                    actions.push(TableAction::Inspect(rec.key.remote_addr.clone(), rec.process_name.clone()));
                                }
                            }
                            if row.resp.secondary_clicked() { new_selected = Some(rec.key.clone()); }
                            if row.resp.double_clicked() { toggle_expand = Some(rec.key.clone()); }
                            // Board F: hover the verdict and it explains itself.
                            let on_pill = row.resp.hover_pos().map_or(false, |p| row.cell(1).contains(p));
                            if on_pill { row.resp.clone().on_hover_ui(|ui| explain_card(ui, rec)); }
                            row.resp.context_menu(|ui| {
                                row_menu(ui, rec, tc.frozen.contains(&rec.pid), trusted, elevated, &mut actions);
                            });
                        }
                        Item::Detail(ri) => paint_detail(&painter, row, &records[*ri], services.get(&records[*ri].pid),
                                                         socket_svcs.get(&sock_key(&records[*ri]))),
                        Item::Hint => paint_hint(&painter, row.rect),
                    }
                });

        if self.preview_explain {
            if let Some(rec) = self.selected.as_ref().and_then(|k| records.iter().find(|r| &r.key == k)) {
                egui::Area::new(egui::Id::new("preview_explain")).fixed_pos(ui.min_rect().min + egui::vec2(120.0, 150.0)).show(ui.ctx(), |ui| {
                    egui::Frame::popup(ui.style()).show(ui, |ui| explain_card(ui, rec));
                });
            }
        }
        if self.preview_row_menu {
            if let Some(rec) = self.selected.as_ref().and_then(|k| records.iter().find(|r| &r.key == k)) {
                let base = ui.min_rect().min + egui::vec2(560.0, 150.0);
                let mut a2 = Vec::new();
                egui::Area::new(egui::Id::new("preview_row_menu")).fixed_pos(base).show(ui.ctx(), |ui| {
                    egui::Frame::menu(ui.style()).show(ui, |ui| row_menu(ui, rec, tc.frozen.contains(&rec.pid), trusted, elevated, &mut a2));
                });
            }
        }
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
                        egui::Frame::menu(ui.style()).show(ui, |ui| group_menu(ui, g, records, tc.frozen, trusted, elevated, &mut c2, &mut a2));
                    });
            }
        }

        if let Some(c) = out.header_clicked.filter(|&c| c > 0) {
            let col = shown[c - 1];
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
                GroupCmd::ShowOnly(name) => self.search = format!("proc:{}", name),
                GroupCmd::Ungroup => self.group_by = GroupBy::None,
            }
        }
        self.pending_actions.extend(actions);
    }

    fn select_item(&mut self, it: &Item, records: &[ConnectionRecord], groups: &[Group]) {
        match it {
            Item::Group(g) => { self.selected_group = Some(groups[*g].key.clone()); self.selected = None; }
            Item::Row(i, _) => { self.selected = Some(records[*i].key.clone()); self.selected_group = None; }
            Item::Detail(_) | Item::Hint => {}
        }
        self.scroll_to_sel = true;
    }

    /// Keyboard (board C): ↑/↓ walk the rows and headers; Enter inspects a
    /// connection or folds a header; ←/→ fold and unfold; F freeze, E
    /// explain, B block, T trust the program, K kick, Ctrl C copy the
    /// address; Space opens a connection's detail. Returns true when a fold
    /// or detail changed.
    fn keyboard(&mut self, ui: &egui::Ui, records: &[ConnectionRecord], items: &[Item], groups: &[Group],
                frozen: &HashSet<u32>) -> bool {
        if self.keys_off || ui.memory(|m| m.focused().is_some() || m.any_popup_open()) || items.is_empty() { return false; }
        let pressed = |k: egui::Key| ui.input(|i| i.key_pressed(k) && !i.modifiers.any());
        // Text selected in a label (an alert's message, say) is what Ctrl C
        // means then: the row's address must not replace it a frame later.
        let label_sel = egui::text_selection::LabelSelectionState::load(ui.ctx()).has_selection();
        let copy = !label_sel && ui.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Copy))
            || (i.modifiers.command && i.key_pressed(egui::Key::C)));
        let nav: Vec<&Item> = items.iter().filter(|it| matches!(it, Item::Group(_) | Item::Row(..))).collect();
        if nav.is_empty() { return false; }
        let pos = nav.iter().position(|it| self.item_is_selected(it, records, groups));
        let down = pressed(egui::Key::ArrowDown);
        let up = pressed(egui::Key::ArrowUp);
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
        let fold = pressed(egui::Key::ArrowLeft);
        let unfold = pressed(egui::Key::ArrowRight);
        let enter = pressed(egui::Key::Enter);
        let elevated = self.elevated;
        match nav[p] {
            Item::Group(gi) => {
                let g = &groups[*gi];
                let acts = group_keys(g, records, frozen, elevated, |k| pressed(k), copy);
                self.pending_actions.extend(acts);
                if enter || pressed(egui::Key::Space) || (fold && !g.collapsed) {
                    let f = if fold { true } else { !g.collapsed };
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
                let acts = row_keys(rec, frozen.contains(&rec.pid), elevated, |k| pressed(k), copy);
                self.pending_actions.extend(acts);
                if enter && !rec.key.remote_addr.is_empty() && rec.key.protocol != "UDP" {
                    self.pending_actions.push(TableAction::Inspect(rec.key.remote_addr.clone(), rec.process_name.clone()));
                }
                if pressed(egui::Key::Space) {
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
            Item::Detail(_) | Item::Hint => {}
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

/// The group a record folds under when grouped by the other end: its
/// network's owner, else its address; open doors and your own network apart.
fn remote_key(rec: &ConnectionRecord) -> String {
    if rec.key.protocol == "UDP" || rec.key.remote_addr.is_empty() { return LISTEN_KEY.to_string(); }
    if crate::utils::net::is_local_ip(&rec.key.remote_addr) { return LAN_KEY.to_string(); }
    let owner = org_name(&rec.geo.asn);
    if owner.is_empty() { rec.key.remote_addr.clone() } else { owner.to_lowercase() }
}

/// "AS15169 Google LLC" → "Google LLC".
fn org_name(asn: &str) -> String {
    let t = asn.trim();
    match t.split_once(' ') {
        Some((a, rest)) if a.len() > 2 && a.is_char_boundary(2) && a[..2].eq_ignore_ascii_case("as") && a[2..].bytes().all(|b| b.is_ascii_digit()) => rest.trim().to_string(),
        _ => t.to_string(),
    }
}

impl Group {
    /// The unidentified / unnamed-services / doors / LAN buckets (not a program or owner).
    fn special(&self) -> bool { self.key.starts_with('\u{1}') }

    fn new(key: String, first: usize) -> Self {
        Self {
            key, title: String::new(), remote: false, names: Vec::new(), members: vec![first], collapsed: false,
            worst: u8::MAX, worst_i: first, foes: 0, unexplained: 0, unidentified: 0, routine: 0,
            friends: 0, listening: 0, live: 0, dests: Vec::new(), ports: Vec::new(),
            countries: Vec::new(), org: String::new(), orgs: 0, oldest: f64::MAX, pids: Vec::new(),
            services: 0, svc_names: Vec::new(), tx: 0, rx: 0, frozen: false, unsigned: false, copies: false,
            icon_path: String::new(),
        }
    }

    fn summarize(&mut self, records: &[ConnectionRecord], services: &HashMap<u32, SvcInfo>,
                 socket_svcs: &HashMap<(u32, bool, u16), String>, frozen: &HashSet<u32>) {
        let mut dests: HashSet<&str> = HashSet::new();
        let mut ports: HashSet<u16> = HashSet::new();
        let mut countries: HashSet<&str> = HashSet::new();
        let mut orgs: HashMap<&str, usize> = HashMap::new();
        let mut pids: HashSet<u32> = HashSet::new();
        let mut paths: HashMap<&str, HashSet<&str>> = HashMap::new();
        let mut names: Vec<String> = Vec::new();
        let mut svc_names: Vec<String> = Vec::new();
        for &i in &self.members {
            let r = &records[i];
            if let Some(s) = row_service(services.get(&r.pid), socket_svcs.get(&sock_key(r))).filter(|s| s.exact) {
                if !svc_names.contains(&s.label) { svc_names.push(s.label); }
            }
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
            } else if r.key.local_port != 0 {
                ports.insert(r.key.local_port);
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
        svc_names.sort_by_key(|n| n.to_ascii_lowercase());
        self.svc_names = svc_names;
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
        if self.remote {
            // Grouped by the other end: the owner (or address) is the title,
            // the programs talking to it are the names.
            let r0 = &records[self.members[0]];
            self.title = match self.key.as_str() {
                LISTEN_KEY => "open doors".into(),
                LAN_KEY => "your network".into(),
                _ => { let o = org_name(&r0.geo.asn); if o.is_empty() { r0.key.remote_addr.clone() } else { o } }
            };
            self.names = names;
            return;
        }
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

    /// One real program (not a family, not Windows itself, not a bucket):
    /// the program actions (freeze, block, trust) can act on it.
    fn single_program(&self) -> bool {
        !self.remote && !self.special() && self.names.len() == 1 && self.pids.iter().all(|&p| p > 4)
    }
}

/// The socket a record is, as the service tags key it: (PID, UDP?, local port).
fn sock_key(r: &ConnectionRecord) -> (u32, bool, u16) {
    (r.pid, r.key.protocol == "UDP", r.key.local_port)
}

/// The service a row belongs to, in words.
#[derive(Debug, Clone, PartialEq)]
struct RowService {
    label: String,
    /// Known exactly (Windows' own socket tag, or the only service in the
    /// process) — else it is one of several.
    exact: bool,
}

/// Windows' tag on the socket wins; a process running one service is that
/// service; several without a tag are said to be "one of" them.
fn row_service(svc: Option<&SvcInfo>, sock: Option<&String>) -> Option<RowService> {
    if let Some(n) = sock.filter(|n| !n.is_empty()) {
        return Some(RowService { label: n.clone(), exact: true });
    }
    let s = svc.filter(|s| !s.label.is_empty())?;
    Some(if s.count == 1 { RowService { label: s.label.clone(), exact: true } }
         else { RowService { label: format!("one of: {}", s.label), exact: false } })
}

/// "SSDP Discovery" · "DNS Client and SSDP Discovery" · "5 Windows services
/// (DNS Client, IKE… +3)" — None when there are none.
fn services_words(names: &[String]) -> Option<String> {
    match names {
        [] => None,
        [one] => Some(one.clone()),
        [a, b] => Some(format!("{} and {}", a, b)),
        [a, b, rest @ ..] => Some(format!("{} Windows services ({}, {} +{})", names.len(), a, b, rest.len())),
    }
}

/// The header's short story, after its name (board C): why it reads as it
/// does, in a few words.
fn group_why(g: &Group, records: &[ConnectionRecord], services: &HashMap<u32, SvcInfo>,
             trusted: &HashMap<String, f64>, now: f64) -> String {
    let wr = &records[g.worst_i];
    let n_prog = g.names.len();
    if g.remote {
        let list = g.names.iter().take(2).cloned().collect::<Vec<_>>().join(", ");
        let more = n_prog.saturating_sub(2);
        return if more > 0 { format!("{} +{}", list, more) } else { list };
    }
    if g.key == SERVICES_KEY {
        let not_yet = g.unexplained + g.unidentified;
        return format!("{} Windows service{}{}", g.services, if g.services == 1 { "" } else { "s" },
            if not_yet > 0 { format!(" \u{00B7} {} not yet explained", not_yet) } else { String::new() });
    }
    if g.key == UNIDENTIFIED_KEY {
        return "Windows names these only for an Administrator, or they already exited".into();
    }
    let _ = services;
    if g.foes > 0 {
        let why = wr.verdict_reason.trim();
        let neg = wr.evidence.factors.iter().find(|f| f.weight < 0).map(|f| f.text.as_str()).unwrap_or("");
        return if !why.is_empty() { why.to_string() } else if !neg.is_empty() { neg.to_string() } else { "on a foe list".into() };
    }
    if g.unexplained > 0 {
        let neg = wr.evidence.factors.iter().find(|f| f.weight < 0).map(|f| f.text.clone());
        let n = g.unexplained;
        return match neg {
            Some(t) => format!("{} \u{00B7} {} not explained yet", t, n),
            None => format!("{} not explained yet", n),
        };
    }
    if g.listening == g.members.len() {
        let reach = g.members.iter().filter(|&&i| {
            let a = records[i].key.local_addr.as_str();
            !(a.starts_with("127.") || a == "::1")
        }).count();
        let from = services_words(&g.svc_names).map(|w| format!(" from {}", w)).unwrap_or_default();
        return if reach > 0 { format!("open doors{} \u{00B7} {} reach your network", from, reach) } else { format!("open doors{} on this PC only", from) };
    }
    if g.friends > 0 && g.friends + g.listening == g.members.len() {
        if let Some(at) = trusted.get(&g.title.to_lowercase()) {
            return format!("you trusted it \u{00B7} {}", day_text(*at, now));
        }
        if g.dests.iter().all(|d| crate::utils::net::is_local_ip(d)) { return "talks only inside your network".into(); }
        return "talks to addresses you marked as friends".into();
    }
    // Routine: what explains it.
    let pos: Vec<&str> = wr.evidence.factors.iter().filter(|f| f.weight > 0).take(2).map(|f| f.text.as_str()).collect();
    if pos.is_empty() { String::new() } else { pos.join(" \u{00B7} ") }
}

/// "today 16:21" / "12 Sep" for a past time.
fn day_text(at: f64, now: f64) -> String {
    use chrono::TimeZone;
    let Some(d) = chrono::Local.timestamp_opt(at as i64, 0).single() else { return String::new() };
    if now - at < 20.0 * 3600.0 { d.format("today %H:%M").to_string() } else { d.format("%-d %b").to_string() }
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

/// The row the preview's `expand` hook opens (it only draws, never acts): a
/// settled live connection to a public address from a named program — or,
/// while replaying, a replayed row (never assessed, maybe with no recorded
/// file), so its detail ("checked now", "today's verdict") can be captured.
fn preview_expandable(r: &ConnectionRecord) -> bool {
    let public = r.key.protocol != "UDP" && !r.key.remote_addr.is_empty() && !crate::utils::net::is_local_ip(&r.key.remote_addr);
    if crate::core::replay::is_replayed(&r.verdict_reason) { return public && r.pid > 4; }
    public && r.evidence.assessed && r.evidence.settled && r.pid > 4 && !r.process_path.is_empty()
}

/// The row a preview hook opens (preview only; hooks draw, never act).
/// Waiting on a replay: a replayed row, an old entry with no recorded file
/// first (its detail shows "today's verdict"), else one with a file (its SIG
/// line shows "checked now"). Otherwise the first `live_ok` row.
fn preview_pick(records: &[ConnectionRecord], order: &[usize], wait_replay: bool,
                live_ok: impl Fn(&ConnectionRecord) -> bool) -> Option<usize> {
    if wait_replay {
        let replayed = |i: usize| crate::core::replay::is_replayed(&records[i].verdict_reason) && preview_expandable(&records[i]);
        return order.iter().copied().find(|&i| replayed(i) && records[i].process_path.is_empty())
            .or_else(|| order.iter().copied().find(|&i| replayed(i)));
    }
    order.iter().copied().find(|&i| live_ok(&records[i]))
}

/// The SIG line of a row's detail. A replayed row's file is the one its log
/// entry recorded, but its signature was checked now: said so, since the
/// file may have been replaced since (Truth).
fn signature_words(rec: &ConnectionRecord) -> (String, egui::Color32) {
    let now = if crate::core::replay::is_replayed(&rec.verdict_reason) { " (checked now, not when logged)" } else { "" };
    if rec.pid <= 4 {
        ("\u{2014} Windows itself (the kernel) \u{2014} no program file to check".to_string(), theme::COLOR_TEXT_DIM)
    } else if rec.process_path.is_empty() {
        // No file (a program Windows won't name without Administrator):
        // nothing to verify — never claim "unsigned".
        ("\u{2014} no program file to check".to_string(), theme::COLOR_TEXT_DIM)
    } else if rec.sig_pending {
        (format!("\u{2026} verifying signature (background){}", now), egui::Color32::from_rgb(170, 160, 120))
    } else if rec.signed {
        let cn = if rec.signer.is_empty() { "unknown signer".to_string() } else { rec.signer.clone() };
        (format!("\u{2714} SIGNED  {}{}", cn, now), egui::Color32::from_rgb(90, 190, 90))
    } else {
        (format!("\u{2716} UNSIGNED{} \u{2014} verify manually", now), egui::Color32::from_rgb(225, 95, 70))
    }
}

/// The verdict shape and word for a row (a FOE diamond, a ROUTINE dash, ...).
/// A socket with no other end says LISTENING rather than a verdict about no one.
fn verdict_mark(rec: &ConnectionRecord) -> (theme::Mark, &'static str) {
    if rec.classification != Classification::Foe && attention_rank(rec) == 5 {
        return (theme::Mark::Listening, "LISTENING");
    }
    let routine = rec.classification == Classification::Unknown && rec.evidence.routine;
    let m = theme::classification_mark(rec.classification, routine);
    (m, m.word())
}

/// A verdict's text colour (the tile behind a program's letter).
fn mark_color(m: theme::Mark) -> egui::Color32 {
    match m {
        theme::Mark::Foe => theme::COLOR_FOE,
        theme::Mark::Friend => theme::COLOR_FRIEND,
        theme::Mark::Unknown => theme::COLOR_UNKNOWN,
        theme::Mark::Routine => theme::COLOR_ROUTINE,
        theme::Mark::Listening => theme::COLOR_LISTEN,
        theme::Mark::Frozen => theme::COLOR_FROZEN,
    }
}

/// Last-5-buckets activity mini-bars. Painted rather than drawn with ▁▂▃
/// block glyphs, which the bundled font lacks (they fell back to a solid box).
fn paint_spark(p: &egui::Painter, c: egui::Rect, samples: &[u32]) {
    const N: usize = 5;
    let samples = &samples[samples.len().saturating_sub(N)..];
    let max_v = samples.iter().copied().max().unwrap_or(0).max(1);
    let bw = 6.0;
    let gap = 3.0;
    let x0 = c.left() + PAD;
    let base = c.bottom() - 9.0;
    let full = c.height() - 18.0;
    let off = N - samples.len();
    for k in 0..N {
        let x = x0 + k as f32 * (bw + gap);
        p.rect_filled(egui::Rect::from_min_max(egui::pos2(x, base - full), egui::pos2(x + bw, base)),
            1.0, theme::COLOR_PANEL_2);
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

/// One line of differently-coloured runs, elided with … to `max_w`.
fn runs_galley(p: &egui::Painter, runs: &[(String, egui::FontId, egui::Color32)], max_w: f32)
    -> std::sync::Arc<egui::Galley>
{
    let mut job = egui::text::LayoutJob::default();
    for (t, f, c) in runs {
        job.append(t, 0.0, egui::TextFormat { font_id: f.clone(), color: *c, ..Default::default() });
    }
    job.wrap = egui::text::TextWrapping { max_width: max_w.max(4.0), max_rows: 1, break_anywhere: true,
                                          overflow_character: Some('\u{2026}') };
    p.layout_job(job)
}

/// Paint runs left-aligned in `c` (board padding), vertically centred.
fn paint_runs(p: &egui::Painter, c: egui::Rect, x: f32, runs: &[(String, egui::FontId, egui::Color32)]) {
    let g = runs_galley(p, runs, c.right() - PAD - x);
    p.galley(egui::pos2(x, c.center().y - g.size().y / 2.0), g, theme::COLOR_TEXT);
}

/// One text in a cell (board padding), elided; right-aligned for numbers.
fn cell(p: &egui::Painter, c: egui::Rect, text: &str, col: egui::Color32, font: egui::FontId, right: bool) {
    let mut job = egui::text::LayoutJob::single_section(text.to_string(),
        egui::TextFormat { font_id: font, color: col, ..Default::default() });
    job.wrap = egui::text::TextWrapping { max_width: (c.width() - PAD * 2.0).max(4.0), max_rows: 1,
                                          break_anywhere: true, overflow_character: Some('\u{2026}') };
    let g = p.layout_job(job);
    let x = if right { c.right() - PAD - g.size().x } else { c.left() + PAD };
    p.galley(egui::pos2(x, c.center().y - g.size().y / 2.0), g, col);
}

/// A network-kind tag (board C's small filled pill): CLOUD, CDN, HOSTING,
/// LAN… Returns its right edge.
fn paint_inf(p: &egui::Painter, x: f32, cy: f32, text: &str, fg: egui::Color32, bg: egui::Color32) -> f32 {
    let g = theme::spaced(p, &text.to_uppercase(), theme::strong(9.5), fg, 0.95);
    let r = egui::Rect::from_min_size(egui::pos2(x, cy - 9.0), egui::vec2(g.size().x + 14.0, 18.0));
    p.rect_filled(r, 3.0, bg);
    p.galley(egui::pos2(r.left() + 7.0, r.center().y - g.size().y / 2.0), g, fg);
    r.right()
}

/// "Who runs it": the network's kind, its owner, its country.
fn paint_who(p: &egui::Painter, c: egui::Rect, asn: &str, owner: &str, cc: &str, local: Option<&str>) {
    let mut x = c.left() + PAD;
    let quiet = (theme::COLOR_TEXT_2, egui::Color32::from_rgb(21, 19, 15));
    if let Some(words) = local {
        x = paint_inf(p, x, c.center().y, "LAN", quiet.0, quiet.1) + 8.0;
        paint_runs(p, c, x, &[(words.to_string(), theme::mono(theme::FS_SM), theme::COLOR_TEXT_2),
                              ("  \u{2014}".into(), theme::mono(theme::FS_SM), theme::COLOR_TEXT_DIM)]);
        return;
    }
    if let Some(t) = crate::core::infra::classify(asn) {
        let (fg, bg) = theme::infra_pill(t);
        let word = match t { crate::core::infra::Infra::Cdn => "CDN", crate::core::infra::Infra::Cloud => "Cloud",
                             crate::core::infra::Infra::Hosting => "Hosting", _ => t.tag() };
        x = paint_inf(p, x, c.center().y, word, fg, bg) + 8.0;
    }
    let mut runs = vec![(if owner.is_empty() { "\u{2014}".to_string() } else { owner.to_string() }, theme::mono(theme::FS_SM), theme::COLOR_TEXT_2)];
    if !cc.is_empty() { runs.push((format!("  {}", cc), theme::mono(theme::FS_SM), theme::COLOR_TEXT_DIM)); }
    paint_runs(p, c, x, &runs);
}

/// A program's 18 px tile: its real icon, else its first letter on its verdict colour.
fn paint_tile(p: &egui::Painter, at: egui::Pos2, name: &str, icon: Option<egui::TextureId>, col: egui::Color32) {
    let r = egui::Rect::from_min_size(at, egui::vec2(TILE, TILE));
    if let Some(t) = icon {
        p.image(t, r, egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)), egui::Color32::WHITE);
        return;
    }
    p.rect_filled(r, 3.0, col);
    let ch: String = name.trim_start_matches(|c: char| !c.is_alphanumeric()).chars().next()
        .map(|c| c.to_uppercase().collect()).unwrap_or_else(|| "?".into());
    p.text(r.center() + egui::vec2(0.0, 0.5), egui::Align2::CENTER_CENTER, ch, theme::strong(10.0), theme::COLOR_PANEL);
}

/// "1.2 MB", "80 KB", "512 B".
fn short_bytes(b: u64) -> String {
    let v = b as f64;
    if b < 1024 { format!("{} B", b) }
    else if v < 1024.0 * 1024.0 { let k = v / 1024.0; if k < 10.0 { format!("{:.1} KB", k) } else { format!("{:.0} KB", k) } }
    else if v < 1024.0 * 1024.0 * 1024.0 { let m = v / 1048576.0; if m < 10.0 { format!("{:.1} MB", m) } else { format!("{:.0} MB", m) } }
    else { format!("{:.1} GB", v / 1073741824.0) }
}

/// "12 s", "5 m", "3 h", "2 d".
fn short_age(secs: f64) -> String {
    let s = secs.max(0.0);
    if s < 60.0 { format!("{} s", s as u64) }
    else if s < 3600.0 { format!("{} m", (s / 60.0) as u64) }
    else if s < 172_800.0 { format!("{} h", (s / 3600.0) as u64) }
    else { format!("{} d", (s / 86_400.0) as u64) }
}

/// A TCP state in plain words, and its colour.
fn state_words(rec: &ConnectionRecord) -> (&'static str, egui::Color32) {
    if rec.key.protocol == "UDP" || rec.state == "LISTEN" { return ("listening", theme::COLOR_LISTEN); }
    match rec.state.as_str() {
        "ESTABLISHED" => ("open", theme::EVIDENCE_POS),
        "SYN_SENT" | "SYN_RECV" => ("opening", theme::SEV_MEDIUM),
        "" => ("\u{2014}", theme::COLOR_TEXT_DIM),
        _ => ("closing", theme::COLOR_TEXT_DIM),
    }
}

fn data_text(tx: u64, rx: u64) -> String {
    if tx == 0 && rx == 0 { "\u{2014}".into() } else { format!("{} / {}", short_bytes(tx), short_bytes(rx)) }
}

/// How a data row is drawn (where it sits, what it shows next to itself).
struct RowLook<'a> {
    /// Under a group header (Some(last member?)).
    tree:          Option<bool>,
    /// Under a *program* header: the program is the header, the row is the other end.
    under_program: bool,
    frozen:        bool,
    /// The service behind this socket (see `row_service`).
    svc:           Option<RowService>,
    icon:          Option<egui::TextureId>,
    host:          Option<&'a String>,
}

#[allow(clippy::too_many_arguments)]
fn paint_row(p: &egui::Painter, row: &RowCtx, cols: &[Column], rec: &ConnectionRecord, selected: bool, now: f64,
             sparklines: &HashMap<String, VecDeque<u32>>, look: &RowLook) {
    let r = row.rect;
    // Board C: rows sit on the plate; hover lifts them, selection washes gold
    // with a bar at the left. The verdict rides on the pill (shape + word).
    if selected {
        p.rect_filled(r, 0.0, theme::COLOR_PANEL_3);
        p.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(2.0, r.height())), 0.0, theme::P_PHOSPHOR);
    } else if row.resp.hovered() {
        p.rect_filled(r, 0.0, theme::COLOR_PANEL_2);
    }
    p.hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_RULE));

    let fs = theme::FS_MD - 0.5;
    let font = theme::mono(fs);
    let is_udp = rec.key.protocol == "UDP";
    let listening = is_udp || rec.key.remote_addr.is_empty();
    let local = !listening && crate::utils::net::is_local_ip(&rec.key.remote_addr);

    // Gutter: the tree line tying the row to its header.
    if look.tree.is_some() {
        let g = row.cell(0);
        let x = g.left() + 18.5;
        let st = egui::Stroke::new(1.0_f32, theme::COLOR_TREE);
        p.vline(x, g.y_range(), st);
        p.hline(x..=x + 10.0, g.center().y, st);
    }

    for (k, &col) in cols.iter().enumerate() {
        let c = row.cell(k + 1);
        match col {
            Column::Status => {
                let (m, word) = verdict_mark(rec);
                let mut x = theme::paint_pill(p, egui::pos2(c.left() + PAD, c.center().y), m, Some(word)).right() + 6.0;
                // Rare facts the pill can't carry: blocked, honeypot, frozen, contested.
                for (flag, on, fcol) in [("B", rec.blocked, theme::COLOR_FOE),
                                         ("HP", rec.honeypot_suspect, theme::SEV_HIGH),
                                         ("\u{2744}", look.frozen, theme::COLOR_FROZEN),
                                         ("!?", rec.verdict_reason.starts_with(crate::core::tracker::CONTESTED_PREFIX), theme::SEV_MEDIUM)] {
                    if on && x < c.right() - 8.0 {
                        let g = p.layout_no_wrap(flag.to_string(), theme::strong(theme::FS_XS - 1.0), fcol);
                        p.galley(egui::pos2(x, c.center().y - g.size().y / 2.0), g.clone(), fcol);
                        x += g.size().x + 4.0;
                    }
                }
            }
            Column::Program => {
                let mut x = c.left() + PAD;
                let mut runs: Vec<(String, egui::FontId, egui::Color32)> = Vec::new();
                let unsigned = unsigned_file(rec);
                if !look.under_program {
                    // The program first: tile, name (+ the service it runs).
                    let (m, _) = verdict_mark(rec);
                    paint_tile(p, egui::pos2(x, c.center().y - TILE / 2.0), &rec.process_name, look.icon, mark_color(m));
                    x += TILE + 10.0;
                    let name_col = if rec.process_name.starts_with('<') { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT };
                    match &look.svc {
                        Some(s) if is_unidentified(rec) => runs.push((s.label.clone(), font.clone(), theme::COLOR_TEXT)),
                        Some(s) => {
                            runs.push((rec.process_name.clone(), font.clone(), name_col));
                            runs.push((format!("  {}", s.label), theme::mono(theme::FS_SM), theme::COLOR_SERVICE));
                        }
                        None => runs.push((rec.process_name.clone(), font.clone(), name_col)),
                    }
                    if unsigned { runs.push(("  unsigned".into(), theme::mono(theme::FS_SM), theme::SEV_HIGH)); }
                    runs.push(("  \u{2192}  ".into(), font.clone(), theme::COLOR_TEXT_DIM));
                } else if unsigned {
                    runs.push(("unsigned  ".into(), theme::mono(theme::FS_SM), theme::SEV_HIGH));
                }
                if listening {
                    runs.push((format!("listening on :{}", rec.key.local_port), font.clone(), theme::COLOR_TEXT_DIM));
                } else {
                    match look.host.map(String::as_str) {
                        Some("") => runs.push(("(no name) ".into(), font.clone(), theme::COLOR_TEXT)),
                        Some(h) => runs.push((format!("{} ", h), font.clone(), theme::COLOR_TEXT)),
                        None => {}
                    }
                    runs.push((rec.key.remote_addr.clone(), font.clone(),
                               if look.host.is_some() { theme::COLOR_TEXT_DIM } else { theme::COLOR_TEXT }));
                }
                // Under the program's header the service is what tells the
                // rows apart (svchost: one name, many jobs).
                if look.under_program {
                    if let Some(s) = &look.svc {
                        runs.push((format!("  \u{00B7} {}", s.label), theme::mono(theme::FS_SM), theme::COLOR_SERVICE));
                    }
                }
                paint_runs(p, c, x, &runs);
            }
            Column::Who => {
                if listening {
                    paint_who(p, c, "", "", "", Some("this PC"));
                } else if local {
                    paint_who(p, c, "", "", "", Some("your network"));
                } else {
                    paint_who(p, c, &rec.geo.asn, &org_name(&rec.geo.asn), &rec.geo.country_code, None);
                }
            }
            Column::Port => {
                let port = if listening { rec.key.local_port } else { rec.key.remote_port };
                cell(p, c, &if port == 0 { "\u{2014}".to_string() } else { port.to_string() }, theme::COLOR_TEXT, font.clone(), false);
            }
            Column::Local => {
                cell(p, c, &format!("{}:{}", rec.key.local_addr, rec.key.local_port), theme::COLOR_TEXT_2, font.clone(), false);
            }
            Column::State => {
                let (w, sc) = state_words(rec);
                cell(p, c, &format!("\u{25CF} {}", w), sc, font.clone(), false);
            }
            Column::Data => cell(p, c, &data_text(rec.tx_bytes, rec.rx_bytes), theme::COLOR_TEXT_2, font.clone(), true),
            Column::Age => cell(p, c, &short_age(now - rec.first_seen), theme::COLOR_TEXT_DIM, font.clone(), true),
            Column::Country => {
                let geo = if rec.geo.country_code.is_empty() && rec.geo.city.is_empty() { "\u{2014}".to_string() } else { rec.geo.display() };
                cell(p, c, &geo, theme::COLOR_TEXT_2, font.clone(), false);
            }
            Column::PID => cell(p, c, &rec.pid.to_string(), theme::COLOR_TEXT_DIM, font.clone(), true),
            Column::Spark => {
                let samples: Vec<u32> = sparklines.get(&rec.process_name)
                    .map(|h| h.iter().copied().collect()).unwrap_or_default();
                paint_spark(p, c, &samples);
            }
        }
    }
}

/// A group's header row (board C): every column carries the aggregate, so a
/// folded program still answers "what is it doing, and does any of it need a
/// look?" — the worst verdict (never hidden by folding), its name and count
/// and why, who it talks to, ports, how many are open, data and age.
#[allow(clippy::too_many_arguments)]
fn paint_group(p: &egui::Painter, row: &RowCtx, cols: &[Column], g: &Group, selected: bool, now: f64,
               records: &[ConnectionRecord], sparklines: &HashMap<String, VecDeque<u32>>,
               icon: Option<egui::TextureId>, why: &str) {
    let r = row.rect;
    // A band; a group with a FOE among its connections reads red.
    let (base, hov) = if g.foes > 0 {
        (egui::Color32::from_rgb(35, 10, 8), egui::Color32::from_rgb(52, 14, 11))
    } else {
        (theme::COLOR_GROUP_BG, theme::COLOR_PANEL_3)
    };
    let fill = if selected { theme::COLOR_SELECTION } else if row.resp.hovered() { hov } else { base };
    p.rect_filled(r, 0.0, fill);
    p.hline(r.x_range(), r.bottom() - 0.5, egui::Stroke::new(1.0_f32, theme::COLOR_GROUP_RULE));
    if selected {
        p.rect_filled(egui::Rect::from_min_size(r.min, egui::vec2(2.0, r.height())), 0.0, theme::P_PHOSPHOR);
    }
    let sm = theme::mono(theme::FS_MD - 0.5);
    let n = g.members.len();
    let (m, word) = if g.worst >= 5 { (theme::Mark::Listening, "LISTENING") } else { verdict_mark(&records[g.worst_i]) };

    // Gutter: a drawn chevron, gold — right when folded, down when open.
    {
        let c = row.cell(0).center();
        let pts = if g.collapsed { vec![c + egui::vec2(-2.5, -4.5), c + egui::vec2(3.5, 0.0), c + egui::vec2(-2.5, 4.5)] }
                  else { vec![c + egui::vec2(-4.5, -2.5), c + egui::vec2(4.5, -2.5), c + egui::vec2(0.0, 3.5)] };
        p.add(egui::Shape::convex_polygon(pts, theme::P_PHOSPHOR, egui::Stroke::NONE));
    }
    let dash = "\u{2014}".to_string();
    for (k, &col) in cols.iter().enumerate() {
        let c = row.cell(k + 1);
        match col {
            Column::Status => { theme::paint_pill(p, egui::pos2(c.left() + PAD, c.center().y), m, Some(word)); }
            Column::Program => {
                let x = c.left() + PAD;
                let tile_col = if g.key == UNIDENTIFIED_KEY { theme::COLOR_TEXT_DIM } else { mark_color(m) };
                paint_tile(p, egui::pos2(x, c.center().y - TILE / 2.0), &g.title, icon, tile_col);
                let title_col = if g.key == UNIDENTIFIED_KEY { theme::COLOR_TEXT_2 } else { theme::COLOR_TEXT };
                let mut runs = vec![(g.title.clone(), theme::strong(13.5), title_col),
                                    (format!("  \u{00D7}{}", n), sm.clone(), theme::COLOR_TEXT_DIM)];
                if g.frozen { runs.push(("  \u{2744} frozen".into(), sm.clone(), theme::COLOR_FROZEN)); }
                if g.unsigned && !g.remote { runs.push(("  unsigned".into(), sm.clone(), theme::SEV_HIGH)); }
                if g.names.len() > 1 && !g.special() && !g.remote {
                    runs.push((format!("  +{} similar", g.names.len() - 1), sm.clone(), theme::COLOR_SERVICE));
                }
                if g.copies { runs.push(("  2+ copies".into(), sm.clone(), theme::SEV_MEDIUM)); }
                if !why.is_empty() { runs.push((format!("  {}", why), sm.clone(), theme::COLOR_TEXT_2)); }
                paint_runs(p, c, x + TILE + 10.0, &runs);
            }
            Column::Who => {
                if g.worst >= 5 && g.dests.is_empty() {
                    paint_who(p, c, "", "", "", Some("this PC"));
                } else if !g.dests.is_empty() && g.dests.iter().all(|d| crate::utils::net::is_local_ip(d)) {
                    paint_who(p, c, "", "", "", Some("your network"));
                } else {
                    let owner = if g.orgs > 1 { format!("{} +{}", g.org, g.orgs - 1) } else { g.org.clone() };
                    let cc = match g.countries.len() { 0 => String::new(), 1 => g.countries[0].clone(),
                                                       k => format!("{} +{}", g.countries[0], k - 1) };
                    paint_who(p, c, &g.org, &owner, &cc, None);
                }
            }
            Column::Port => {
                let port = match g.ports.len() { 0 => dash.clone(), 1 => g.ports[0].to_string(),
                                                 k => format!("{} +{}", g.ports[0], k - 1) };
                cell(p, c, &port, theme::COLOR_TEXT_2, sm.clone(), false);
            }
            Column::Local => cell(p, c, &format!("{} local", n), theme::COLOR_TEXT_DIM, sm.clone(), false),
            Column::State => {
                let opening = g.members.iter().filter(|&&i| matches!(records[i].state.as_str(), "SYN_SENT" | "SYN_RECV")).count();
                let (t, sc) = if g.live > 0 { (format!("{} open", g.live), theme::EVIDENCE_POS) }
                              else if opening > 0 { (format!("{} opening", opening), theme::SEV_MEDIUM) }
                              else if g.listening > 0 { (format!("{} listening", g.listening), theme::COLOR_LISTEN) }
                              else { ("closing".to_string(), theme::COLOR_TEXT_DIM) };
                cell(p, c, &t, sc, sm.clone(), false);
            }
            Column::Data => cell(p, c, &data_text(g.tx, g.rx), theme::COLOR_TEXT_2, sm.clone(), true),
            Column::Age => {
                let age = if g.oldest < f64::MAX { short_age(now - g.oldest) } else { dash.clone() };
                cell(p, c, &age, theme::COLOR_TEXT_DIM, sm.clone(), true);
            }
            Column::Country => {
                let geo = match g.countries.len() { 0 => dash.clone(), 1 => g.countries[0].clone(),
                                                    k => format!("{} +{}", g.countries[0], k - 1) };
                cell(p, c, &geo, theme::COLOR_TEXT_2, sm.clone(), false);
            }
            Column::PID => {
                let pid = match g.pids.len() { 1 => g.pids[0].to_string(), k => format!("{} PIDs", k) };
                cell(p, c, &pid, theme::COLOR_TEXT_DIM, sm.clone(), true);
            }
            Column::Spark => {
                let mut sum = [0u32; 5];
                for name in &g.names {
                    if let Some(h) = sparklines.get(name) {
                        for (k, v) in h.iter().rev().take(5).enumerate() { sum[4 - k] = sum[4 - k].saturating_add(*v); }
                    }
                }
                paint_spark(p, c, &sum);
            }
        }
    }
}

/// The key line under the last row (board C).
fn paint_hint(p: &egui::Painter, r: egui::Rect) {
    let font = theme::mono(11.5);
    let dim = theme::COLOR_TEXT_DIM;
    let mut x = r.left() + 16.0;
    let y = r.top() + 14.0 + 8.0;
    let text = |p: &egui::Painter, x: &mut f32, t: &str| {
        let g = p.layout_no_wrap(t.to_string(), font.clone(), dim);
        p.galley(egui::pos2(*x, y - g.size().y / 2.0), g.clone(), dim);
        *x += g.size().x;
    };
    let key = |p: &egui::Painter, x: &mut f32, k: &str| {
        let g = p.layout_no_wrap(k.to_string(), theme::mono(theme::FS_XS - 1.0), theme::COLOR_TEXT_2);
        let kr = egui::Rect::from_min_size(egui::pos2(*x, y - (g.size().y + 5.0) / 2.0), g.size() + egui::vec2(10.0, 5.0));
        theme::paint_kbd(p, kr, g);
        *x = kr.right();
    };
    text(p, &mut x, "Right-click any row for actions");
    x += 18.0;
    for (keys, words) in [(&["\u{2191}", "\u{2193}"][..], " move"), (&["Enter"][..], " inspect"), (&["F"][..], " freeze"),
                          (&["E"][..], " explain"), (&["Esc"][..], " close")] {
        for (i, k) in keys.iter().enumerate() {
            if i > 0 { x += 4.0; }
            key(p, &mut x, k);
        }
        text(p, &mut x, words);
        x += 18.0;
    }
}

/// Hover card for a program header: the plain story behind the numbers.
fn group_tooltip(ui: &mut egui::Ui, g: &Group, records: &[ConnectionRecord], services: &HashMap<u32, SvcInfo>) {
    let head = |ui: &mut egui::Ui, t: &str| {
        ui.label(egui::RichText::new(t).font(theme::strong(theme::FS_SM)).color(theme::COLOR_GOLD_BRIGHT));
    };
    let line = |ui: &mut egui::Ui, t: &str, c: egui::Color32| {
        ui.label(egui::RichText::new(t).font(theme::mono(theme::FS_SM)).color(c));
    };
    ui.set_max_width(460.0);
    let n = g.members.len();
    if g.remote {
        head(ui, &format!("{} \u{2014} {} connection{} from {} program{}", g.title, n, if n == 1 { "" } else { "s" },
            g.names.len(), if g.names.len() == 1 { "" } else { "s" }));
        line(ui, &g.names.join(", "), theme::COLOR_TEXT);
    } else {
        head(ui, &format!("{} \u{2014} {} connection{} from {} process{}", g.title, n, if n == 1 { "" } else { "s" },
            g.pids.len(), if g.pids.len() == 1 { "" } else { "es" }));
    }
    if g.key == UNIDENTIFIED_KEY {
        line(ui, "Windows only names these programs for an Administrator, or they closed before they could be named.",
             theme::COLOR_TEXT);
    } else if g.key == SERVICES_KEY {
        line(ui, "Windows won't name these programs without Administrator, but it does say which service each one runs.",
             theme::COLOR_TEXT);
    }
    if g.names.len() > 1 && !g.special() && !g.remote {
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
    if !hosted.is_empty() && !g.remote {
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
    } else if g.foes + g.unexplained + g.unidentified == 0 {
        line(ui, if g.collapsed { "Nothing here needs a look right now \u{2014} folded to keep the list calm." }
                 else { "Nothing here needs a look right now." }, theme::COLOR_ROUTINE);
    }
    line(ui, "click fold/unfold  \u{00B7}  \u{2190}/\u{2192} on the keyboard  \u{00B7}  right-click for actions",
         theme::COLOR_TEXT_DIM);
}

// ── Explain (board F) ──────────────────────────────────────────────

/// What a verdict means for this connection, whether to worry, and where to
/// read more — the card shown over a row's verdict pill.
pub fn explain_card(ui: &mut egui::Ui, rec: &ConnectionRecord) {
    ui.set_max_width(360.0);
    ui.spacing_mut().item_spacing.y = 10.0;
    let (m, word) = verdict_mark(rec);
    let col = mark_color(m);
    let (sub, text, worry, worry_col, note) = match m {
        theme::Mark::Foe => ("on a foe list or a threat list",
            if rec.verdict_reason.is_empty() { "This address is on your foe list or a downloaded threat list.".to_string() }
            else { format!("{}.", rec.verdict_reason.trim_end_matches('.')) },
            "Yes. Have a look now.", theme::SEV_HIGH,
            "Freezing the program stops all its traffic, and you can undo it."),
        theme::Mark::Routine => ("explained by the evidence",
            rec.evidence.factors.iter().filter(|f| f.weight > 0).take(2).map(|f| f.text.clone()).collect::<Vec<_>>().join("; "),
            "No \u{2014} this is information.", theme::COLOR_FRIEND,
            "Not a trust mark: every detector still watches it."),
        theme::Mark::Friend if crate::utils::net::is_local_ip(&rec.key.remote_addr) => ("inside your own network",
            "This address is on your own network or this PC. Those read FRIEND unless you mark them otherwise.".to_string(),
            "No \u{2014} it doesn't leave your network.", theme::COLOR_FRIEND,
            "Every detector still watches it."),
        theme::Mark::Friend => ("you trusted it",
            "You marked this address, or trusted this program, yourself.".to_string(),
            "No \u{2014} you trusted it.", theme::COLOR_FRIEND,
            "Your mark wins, but threat lists are still checked and shown."),
        theme::Mark::Listening => ("an open door on this PC",
            format!("{} is waiting for others to connect on port {}.", rec.process_name, rec.key.local_port),
            "Only if you don't know the program.", theme::COLOR_TEXT_2,
            "Exposure (in the Monitor's dock) shows how far each door reaches."),
        _ if rec.evidence.assessed && rec.evidence.score <= WORTH_A_LOOK_SCORE => ("the facts count against it",
            rec.evidence.factors.iter().filter(|f| f.weight < 0).take(2).map(|f| f.text.clone()).collect::<Vec<_>>().join("; "),
            WORTH_A_LOOK, theme::SEV_MEDIUM,
            "Freezing the program stops all its traffic, and you can undo it."),
        _ => ("nothing explains it yet",
            rec.evidence.factors.iter().filter(|f| f.weight < 0).take(2).map(|f| f.text.clone()).collect::<Vec<_>>().join("; "),
            "No \u{2014} this is information.", theme::COLOR_FRIEND,
            "Every detector watches it; it becomes Routine once the evidence builds up."),
    };
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        ui.label(egui::RichText::new(word).font(theme::strong(14.0)).color(col));
        ui.label(egui::RichText::new(sub).font(theme::mono(theme::FS_SM)).color(theme::COLOR_TEXT_DIM));
    });
    if !text.is_empty() {
        let mut job = egui::text::LayoutJob::default();
        job.append(&text, 0.0, egui::TextFormat { font_id: theme::mono(12.5), color: theme::COLOR_TEXT, line_height: Some(20.0), ..Default::default() });
        job.wrap.max_width = 360.0;
        ui.label(job);
    }
    let mut job = egui::text::LayoutJob::default();
    job.append("Should I worry? ", 0.0, egui::TextFormat { font_id: theme::strong(12.5), color: worry_col, ..Default::default() });
    job.append(worry, 0.0, egui::TextFormat { font_id: theme::mono(12.5), color: worry_col, ..Default::default() });
    job.wrap.max_width = 360.0;
    ui.label(job);
    let (r, _) = ui.allocate_exact_size(egui::vec2(360.0, 1.0), egui::Sense::hover());
    ui.painter().hline(r.x_range(), r.center().y, egui::Stroke::new(1.0_f32, theme::COLOR_HAIR));
    ui.add(egui::Label::new(egui::RichText::new(note).font(theme::mono(11.5)).color(theme::COLOR_TEXT_DIM)).wrap());
    ui.label(egui::RichText::new("Open in Field Guide \u{2192}  E on the selected row, or right-click").font(theme::mono(theme::FS_SM)).color(theme::P_PHOSPHOR));
}

// ── Menus and keys ─────────────────────────────────────────────────

/// The verdict's Field Guide entry for a record.
fn verdict_guide(rec: &ConnectionRecord) -> &'static str {
    match verdict_mark(rec).0 {
        theme::Mark::Foe => "foe",
        theme::Mark::Routine => "routine",
        theme::Mark::Friend => "friend",
        _ => crate::core::field_guide::for_classification(rec.classification).id,
    }
}

/// A record is a program the program actions can act on.
fn named_program(rec: &ConnectionRecord) -> bool {
    rec.pid > 4 && !rec.process_name.is_empty() && !rec.process_name.starts_with('<')
        && !crate::core::process_resolver::is_placeholder_name(&rec.process_name)
}

/// The "More ▸" section of a menu, opened in place (one click; remembered
/// while the menu is open).
fn more_section(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    let id = ui.id().with("more_open");
    let open = ui.data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    if theme::menu_item(ui, "\u{22EF}", "More", if open { "\u{25BE}" } else { "\u{25B8}" }, false, true).clicked() {
        ui.data_mut(|d| d.insert_temp(id, !open));
    }
    if open {
        theme::menu_sep(ui);
        add(ui);
    }
}

/// Board C's right-click menu on a connection, then More ▸ for the rest.
fn row_menu(ui: &mut egui::Ui, rec: &ConnectionRecord, frozen: bool, trusted: &HashMap<String, f64>,
            elevated: bool, actions: &mut Vec<TableAction>) {
    ui.set_width(300.0);
    ui.spacing_mut().item_spacing.y = 0.0;
    let ip = rec.key.remote_addr.clone();
    let has_ip = !ip.is_empty() && rec.key.protocol != "UDP";
    let named = named_program(rec);
    let protected = crate::core::action_center::is_protected_process(&rec.process_name);
    let mut fire = |ui: &mut egui::Ui, resp: egui::Response, a: TableAction| {
        if resp.clicked() { actions.push(a); ui.close_menu(); }
    };
    theme::menu_title(ui, &if has_ip { format!("{} \u{2192} {}", rec.process_name, ip) } else { rec.process_name.clone() });
    let r = theme::menu_item(ui, "?", "Explain this verdict", "E", false, true);
    fire(ui, r, TableAction::Explain(verdict_guide(rec)));
    if frozen {
        let r = theme::menu_item(ui, "\u{25A1}", "Thaw program", "F \u{00B7} undoable", false, true);
        fire(ui, r, TableAction::Thaw(rec.pid));
    } else {
        let ok = named && !protected;
        let r = theme::menu_item(ui, "\u{25A1}", "Freeze program", if ok { "F \u{00B7} undoable" } else { "not this one" }, false, ok)
            .on_disabled_hover_text(if protected { "Windows needs this program to run; freezing it could hang the PC." }
                                    else { "Windows didn't name this program, so there is nothing to freeze." });
        fire(ui, r, TableAction::Freeze(rec.pid, rec.process_name.clone(), rec.process_path.clone()));
    }
    let r = theme::menu_item(ui, "\u{2298}", "Block this address\u{2026}", if elevated { "B" } else { "needs admin" }, true, has_ip && elevated)
        .on_disabled_hover_text(if has_ip { "Needs Administrator \u{2014} restart as admin to use it." } else { "No other end to block." });
    fire(ui, r, TableAction::AskBlock(ip.clone()));
    let r = theme::menu_item(ui, "\u{00D7}", "Kick connection", if elevated { "K" } else { "needs admin" }, false, has_ip && elevated)
        .on_disabled_hover_text("Needs Administrator \u{2014} restart as admin to use it.");
    fire(ui, r, TableAction::KickConnection(rec.key.clone()));
    theme::menu_sep(ui);
    let is_trusted = trusted.contains_key(&rec.process_name.to_lowercase());
    let r = theme::menu_item(ui, "\u{25CF}", if is_trusted { "Stop trusting this program" } else { "Trust this program" },
                             if named { "T" } else { "not this one" }, false, named)
        .on_hover_text("Its connections read FRIEND while its file and signer stay the same. Undoable.")
        .on_disabled_hover_text("Windows didn't name this program, so there is nothing to trust.");
    fire(ui, r, TableAction::ToggleTrust(rec.process_name.clone()));
    let r = theme::menu_item(ui, "\u{29C9}", "Copy address", "Ctrl C", false, has_ip);
    fire(ui, r, TableAction::CopyIP(ip.clone()));
    let r = theme::menu_item(ui, "\u{25A4}", "Open file location", "", false, !rec.process_path.is_empty() && rec.pid > 4)
        .on_disabled_hover_text("Windows didn't give this program's file.");
    fire(ui, r, TableAction::OpenFile(rec.process_path.clone()));
    let r = theme::menu_item(ui, "\u{2261}", "Find in log", "", false, true);
    fire(ui, r, TableAction::FindInLog(if has_ip { ip.clone() } else { rec.process_name.clone() }));
    theme::menu_sep(ui);
    more_section(ui, |ui| {
        let mut fire = |ui: &mut egui::Ui, resp: egui::Response, a: TableAction| {
            if resp.clicked() { actions.push(a); ui.close_menu(); }
        };
        let r = theme::menu_item(ui, "\u{25CF}", "Mark address friend", "", false, has_ip);
        fire(ui, r, TableAction::MarkFriend(ip.clone()));
        let r = theme::menu_item(ui, "\u{25C6}", "Mark address foe", "", true, has_ip);
        fire(ui, r, TableAction::MarkFoe(ip.clone()));
        let r = theme::menu_item(ui, "\u{25CB}", "Clear your mark", "", false, has_ip);
        fire(ui, r, TableAction::MarkUnknown(ip.clone()));
        if let Some(st) = crate::core::field_guide::for_state(&rec.state) {
            let r = theme::menu_item(ui, "?", &format!("Explain state: {}", st.term), "", false, true);
            fire(ui, r, TableAction::Explain(st.id));
        }
        if let Some(pe) = crate::core::field_guide::for_process(&rec.process_name) {
            let r = theme::menu_item(ui, "?", &format!("About {}", pe.name), "", false, true);
            fire(ui, r, TableAction::Explain(pe.id));
        }
        if named {
            let r = theme::menu_item(ui, "\u{25A4}", "Save a case file", "", false, true);
            fire(ui, r, TableAction::CaseFile(rec.process_name.clone()));
        }
        if has_ip && named && !crate::utils::net::is_local_ip(&ip) {
            let r = theme::menu_item(ui, "\u{25C7}", &format!("Zero-Trust: allow for {}", rec.process_name), "", false, true);
            fire(ui, r, TableAction::ZtAllow(rec.process_name.clone(), ip.clone(), rec.key.remote_port));
        }
        let r = theme::menu_item(ui, "\u{2316}", "Look up location again", "", false, has_ip);
        fire(ui, r, TableAction::ResolveGeo(ip.clone()));
        let r = theme::menu_item(ui, "\u{2316}", "Honeypot score", "", false, has_ip);
        fire(ui, r, TableAction::CheckHoneypot(ip.clone()));
        let r = theme::menu_item(ui, "\u{2298}", "Kick and block", if elevated { "" } else { "needs admin" }, true, has_ip && elevated);
        fire(ui, r, TableAction::KickAndBlock(rec.key.clone()));
        if rec.blocked {
            let r = theme::menu_item(ui, "\u{2298}", "Unblock address", "", false, elevated);
            fire(ui, r, TableAction::UnblockIP(ip.clone()));
        }
    });
}

/// The same menu on a group header: the program's actions, then More ▸ for
/// folding and the program-wide tools.
#[allow(clippy::too_many_arguments)]
fn group_menu(ui: &mut egui::Ui, g: &Group, records: &[ConnectionRecord], frozen: &HashSet<u32>,
              trusted: &HashMap<String, f64>, elevated: bool, cmds: &mut Vec<GroupCmd>, actions: &mut Vec<TableAction>) {
    ui.set_width(300.0);
    ui.spacing_mut().item_spacing.y = 0.0;
    theme::menu_title(ui, &g.title);
    let r0 = &records[g.worst_i];
    let single = g.single_program();
    let protected = single && crate::core::action_center::is_protected_process(&g.title);
    let path = g.members.iter().map(|&i| &records[i]).find(|r| !r.process_path.is_empty() && r.pid > 4)
        .map(|r| r.process_path.clone()).unwrap_or_default();
    let mut act = |ui: &mut egui::Ui, resp: egui::Response, a: TableAction| {
        if resp.clicked() { actions.push(a); ui.close_menu(); }
    };
    let explain = if single { crate::core::field_guide::for_process(&g.title).map(|e| e.id) } else { None }
        .unwrap_or_else(|| verdict_guide(r0));
    let r = theme::menu_item(ui, "?", "Explain this verdict", "E", false, true);
    act(ui, r, TableAction::Explain(explain));
    let one_pid = single && g.pids.len() == 1;
    if g.frozen && one_pid {
        let r = theme::menu_item(ui, "\u{25A1}", "Thaw program", "F \u{00B7} undoable", false, true);
        act(ui, r, TableAction::Thaw(g.pids[0]));
    } else {
        let ok = one_pid && !protected && !frozen.contains(&g.pids[0]);
        let r = theme::menu_item(ui, "\u{25A1}", "Freeze program", if ok { "F \u{00B7} undoable" } else { "not this one" }, false, ok)
            .on_disabled_hover_text(if protected { "Windows needs this program to run; freezing it could hang the PC." }
                                    else { "Freeze acts on one running program (this header holds more than one)." });
        act(ui, r, TableAction::Freeze(g.pids[0], g.title.clone(), path.clone()));
    }
    let r = theme::menu_item(ui, "\u{2298}", "Block this program\u{2026}", if !elevated { "needs admin" } else if single { "B" } else { "not this one" },
                             true, single && elevated && !path.is_empty() && !protected)
        .on_disabled_hover_text(if !elevated { "Needs Administrator \u{2014} restart as admin to use it." }
                                else { "Blocking acts on one program with a known file." });
    act(ui, r, TableAction::AskBlockProgram(g.title.clone()));
    theme::menu_item(ui, "\u{00D7}", "Kick its connections", if elevated { "per row" } else { "needs admin" }, false, false)
        .on_disabled_hover_text(if elevated { "Kick one connection at a time from its own row." } else { "Needs Administrator \u{2014} restart as admin to use it." });
    theme::menu_sep(ui);
    let is_trusted = trusted.contains_key(&g.title.to_lowercase());
    let r = theme::menu_item(ui, "\u{25CF}", if is_trusted { "Stop trusting this program" } else { "Trust this program" },
                             if single { "T" } else { "not this one" }, false, single)
        .on_hover_text("Its connections read FRIEND while its file and signer stay the same. Undoable.");
    act(ui, r, TableAction::ToggleTrust(g.title.clone()));
    let addrs: Vec<String> = g.dests.iter().filter(|d| !d.is_empty()).cloned().collect();
    let r = theme::menu_item(ui, "\u{29C9}", if addrs.len() > 1 { "Copy addresses" } else { "Copy address" }, "Ctrl C", false, !addrs.is_empty());
    act(ui, r, TableAction::CopyIP(addrs.join("\n")));
    let r = theme::menu_item(ui, "\u{25A4}", "Open file location", "", false, !path.is_empty() && !g.remote);
    act(ui, r, TableAction::OpenFile(path.clone()));
    let r = theme::menu_item(ui, "\u{2261}", "Find in log", "", false, true);
    act(ui, r, TableAction::FindInLog(g.title.clone()));
    theme::menu_sep(ui);
    more_section(ui, |ui| {
        let mut item = |ui: &mut egui::Ui, glyph: &str, label: &str, c: GroupCmd| {
            if theme::menu_item(ui, glyph, label, "", false, true).clicked() { cmds.push(c); ui.close_menu(); }
        };
        if g.collapsed { item(ui, "\u{25BE}", "Unfold", GroupCmd::Fold(g.key.clone(), false)); }
        else { item(ui, "\u{25B8}", "Fold", GroupCmd::Fold(g.key.clone(), true)); }
        item(ui, "\u{25BE}", "Unfold every group", GroupCmd::FoldAll(false));
        item(ui, "\u{25B8}", "Fold every group", GroupCmd::FoldAll(true));
        item(ui, "\u{25C7}", "Automatic (fold what needs no look)", GroupCmd::Auto);
        if single { item(ui, "\u{2315}", &format!("Show only {}", g.title), GroupCmd::ShowOnly(g.title.clone())); }
        item(ui, "\u{2261}", "One row per connection", GroupCmd::Ungroup);
        if !single { return; }
        let mut act = |ui: &mut egui::Ui, glyph: &str, label: &str, tip: &str, a: TableAction| {
            if theme::menu_item(ui, glyph, label, "", false, true).on_hover_text(tip).clicked() { actions.push(a); ui.close_menu(); }
        };
        theme::menu_sep(ui);
        act(ui, "\u{25A4}", "Save a case file",
            "Everything known about this program \u{2014} file, signature, connections and why, alerts, incidents, actions \u{2014} written to data\\cases as a printable page. It stays on this computer.",
            TableAction::CaseFile(g.title.clone()));
        if addrs.iter().any(|d| !crate::utils::net::is_local_ip(d)) {
            act(ui, "\u{2316}", "Show on the map", "The map shows only this program.", TableAction::ShowOnMap(g.title.clone()));
            act(ui, "\u{25C7}", "Zero-Trust: learn its destinations",
                "Builds an allowlist from what this program already talks to. MONITOR only flags anything new \u{2014} nothing is blocked until you switch it to ENFORCE on the POLICY tab.",
                TableAction::ZtLearn(g.title.clone()));
        }
    });
}

/// Keys on a connection row (board C).
fn row_keys(rec: &ConnectionRecord, frozen: bool, elevated: bool, pressed: impl Fn(egui::Key) -> bool, copy: bool) -> Vec<TableAction> {
    let mut v = Vec::new();
    let ip = rec.key.remote_addr.clone();
    let has_ip = !ip.is_empty() && rec.key.protocol != "UDP";
    let named = named_program(rec);
    if pressed(egui::Key::E) { v.push(TableAction::Explain(verdict_guide(rec))); }
    if pressed(egui::Key::F) {
        if frozen { v.push(TableAction::Thaw(rec.pid)); }
        else if named && !crate::core::action_center::is_protected_process(&rec.process_name) {
            v.push(TableAction::Freeze(rec.pid, rec.process_name.clone(), rec.process_path.clone()));
        }
    }
    if pressed(egui::Key::B) && has_ip {
        v.push(if elevated { TableAction::AskBlock(ip.clone()) } else { TableAction::NeedsAdmin("Blocking an address") });
    }
    if pressed(egui::Key::K) && has_ip {
        v.push(if elevated { TableAction::KickConnection(rec.key.clone()) } else { TableAction::NeedsAdmin("Kicking a connection") });
    }
    if pressed(egui::Key::T) && named { v.push(TableAction::ToggleTrust(rec.process_name.clone())); }
    if copy && has_ip { v.push(TableAction::CopyIP(ip)); }
    v
}

/// Keys on a group header: the program's actions when it is one program.
fn group_keys(g: &Group, records: &[ConnectionRecord], frozen: &HashSet<u32>, elevated: bool,
              pressed: impl Fn(egui::Key) -> bool, copy: bool) -> Vec<TableAction> {
    let mut v = Vec::new();
    let single = g.single_program();
    if pressed(egui::Key::E) {
        let id = if single { crate::core::field_guide::for_process(&g.title).map(|e| e.id) } else { None }
            .unwrap_or_else(|| verdict_guide(&records[g.worst_i]));
        v.push(TableAction::Explain(id));
    }
    if single && g.pids.len() == 1 && pressed(egui::Key::F) {
        if frozen.contains(&g.pids[0]) { v.push(TableAction::Thaw(g.pids[0])); }
        else if !crate::core::action_center::is_protected_process(&g.title) {
            let path = records[g.members[0]].process_path.clone();
            v.push(TableAction::Freeze(g.pids[0], g.title.clone(), path));
        }
    }
    if single && pressed(egui::Key::B) {
        let has_file = g.members.first().map_or(false, |&i| !records[i].process_path.is_empty());
        if !elevated { v.push(TableAction::NeedsAdmin("Blocking a program")); }
        else if has_file && !crate::core::action_center::is_protected_process(&g.title) {
            v.push(TableAction::AskBlockProgram(g.title.clone()));
        }
    }
    if single && pressed(egui::Key::T) { v.push(TableAction::ToggleTrust(g.title.clone())); }
    if copy && !g.dests.is_empty() { v.push(TableAction::CopyIP(g.dests.join("\n"))); }
    v
}

fn paint_detail(p: &egui::Painter, row: &RowCtx, rec: &ConnectionRecord, svc: Option<&SvcInfo>, sock: Option<&String>) {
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
    if let Some(n) = sock {
        lines_l.push(("SERVICE", format!("{} (Windows' own tag on this socket)", n), theme::COLOR_SERVICE));
    }
    if let Some(s) = svc.filter(|s| !s.full.is_empty() && (sock.is_none() || s.count > 1)) {
        lines_l.push((if sock.is_some() { "PROCESS" } else { "SERVICE" }, s.full.clone(), theme::COLOR_SERVICE));
    }
    if !rec.parent_process_name.is_empty() {
        lines_l.push(("PARENT", rec.parent_process_name.clone(), val));
    }
    let (sig, sig_c) = signature_words(rec);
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
        detail_keys_hint(crate::core::replay::is_replayed(&rec.verdict_reason)),
        egui::FontId::monospace(theme::FS_XS), egui::Color32::from_rgb(85, 78, 52));
}

/// The key line under a row's detail. A replayed row is read-only: only the
/// keys that work there (copy, explain, find in log, close) are offered.
fn detail_keys_hint(replayed: bool) -> &'static str {
    if replayed {
        "Space / double-click closes this  \u{2502}  E explain  Ctrl C copy  \u{2502}  right-click: copy, explain, find in log  \u{2502}  read-only"
    } else {
        "Space / double-click closes this  \u{2502}  F freeze  E explain  B block  T trust  K kick  \u{2502}  right-click for more"
    }
}

/// WHY for a replayed row: replayed rows are never judged again, so never
/// "gathering". The verdict logged at the time when the entry kept it; else
/// today's, said plainly. None for a live row.
fn replayed_why(rec: &ConnectionRecord) -> Option<String> {
    if !crate::core::replay::is_replayed(&rec.verdict_reason) { return None; }
    let word = match rec.classification {
        Classification::Foe => "FOE",
        Classification::Friend => "FRIEND",
        Classification::Unknown => "UNKNOWN",
    };
    Some(if rec.verdict_reason.contains("today's verdict") {
        format!("{} today \u{2014} the log kept no verdict or reason for this entry; replayed rows aren't judged again", word)
    } else {
        format!("{} \u{2014} the verdict logged at the time; the log keeps no reasons, and replayed rows aren't judged again", word)
    })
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
    if let Some(why) = replayed_why(rec) {
        let col = match rec.classification {
            Classification::Foe => theme::COLOR_FOE,
            Classification::Friend => theme::COLOR_FRIEND,
            Classification::Unknown => theme::COLOR_UNKNOWN,
        };
        let g = grid::elided(p, &why, col, fs, (width - 72.0).max(120.0));
        p.galley(egui::pos2(x0, at.y), g, col);
        return;
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owner_name_with_accents_is_not_sliced_mid_character() {
        assert_eq!(org_name("T\u{FC}rk Telekom"), "T\u{FC}rk Telekom");
        assert_eq!(org_name("\u{4E2D}\u{56FD}\u{7535}\u{4FE1} Group"), "\u{4E2D}\u{56FD}\u{7535}\u{4FE1} Group");
        assert_eq!(org_name("AS15169 Google LLC"), "Google LLC");
    }

    #[test]
    fn contains_ci_matches_case_insensitively() {
        assert!(contains_ci("Chrome.EXE", "chrome"));
        assert!(contains_ci("svchost.exe", "host"));
        assert!(!contains_ci("svc", "svchost"));
        assert!(contains_ci("Zürich", "zü"));
        assert!(contains_ci("anything", ""));
    }

    /// Round 4: the preview's expand hook can open a replayed row (never
    /// assessed), with or without a recorded file; live rows are unchanged.
    #[test]
    fn the_expand_hook_opens_replayed_rows() {
        let mut r = rec("app.exe", "", 900, "1.2.3.4", 1, "TCP");
        assert!(!preview_expandable(&r), "a live row still needs settled evidence and a file");
        r.verdict_reason = "replayed from the connection log \u{2014} today's verdict (this entry didn't record the one at the time)".into();
        assert!(preview_expandable(&r));
        let mut lan = rec("app.exe", "", 900, "10.0.0.9", 2, "TCP");
        lan.verdict_reason = r.verdict_reason.clone();
        assert!(!preview_expandable(&lan), "a public address, as for live rows");
    }

    /// Round 4c: a replayed row's WHY is never "gathering", and its key line
    /// offers only what works in a read-only replay.
    #[test]
    fn a_replayed_rows_detail_says_what_is_true() {
        let mut r = rec("app.exe", "", 900, "1.2.3.4", 1, "TCP");
        assert!(replayed_why(&r).is_none(), "a live row: the evidence ledger as before");
        assert!(detail_keys_hint(false).contains("F freeze"));
        r.verdict_reason = "replayed from the connection log \u{2014} today's verdict (this entry didn't record the one at the time)".into();
        let why = replayed_why(&r).unwrap();
        assert!(why.starts_with("UNKNOWN today") && why.contains("kept no verdict") && !why.contains("gathering"), "{why}");
        r.verdict_reason = "replayed from the connection log \u{2014} the verdict at the time".into();
        r.classification = Classification::Foe;
        let why = replayed_why(&r).unwrap();
        assert!(why.starts_with("FOE \u{2014} the verdict logged at the time"), "{why}");
        let keys = detail_keys_hint(true);
        for k in ["freeze", "block", "trust", "kick"] { assert!(!keys.contains(k), "{k} in {keys}"); }
        assert!(keys.contains("E explain") && keys.contains("copy") && keys.contains("find in log"), "{keys}");
    }

    /// Round 4b: waiting on a replay, a hook picks a replayed row — an old
    /// entry with no recorded file first — never a live one.
    #[test]
    fn hooks_waiting_on_a_replay_pick_a_replayed_row() {
        let replayed = "replayed from the connection log \u{2014} the verdict at the time";
        let mut live = rec("live.exe", r"C:\x\live.exe", 900, "1.2.3.4", 1, "TCP");
        live.evidence.assessed = true;
        live.evidence.settled = true;
        let mut with_file = rec("new.exe", r"C:\x\new.exe", 901, "1.2.3.5", 2, "TCP");
        with_file.verdict_reason = replayed.into();
        let mut old = rec("old.exe", "", 902, "1.2.3.6", 3, "TCP");
        old.verdict_reason = replayed.into();
        let recs = vec![live, with_file, old];
        assert_eq!(preview_pick(&recs, &[0, 1, 2], true, preview_expandable), Some(2), "the old entry first");
        assert_eq!(preview_pick(&recs, &[0, 1], true, preview_expandable), Some(1), "else a replayed one with a file");
        assert_eq!(preview_pick(&recs, &[0], true, preview_expandable), None, "never the live row");
        assert_eq!(preview_pick(&recs, &[0, 1, 2], false, preview_expandable), Some(0), "not waiting: as before");
    }

    /// Round 2, N6: a replayed row's signer is labelled as checked now.
    #[test]
    fn a_replayed_rows_signer_is_labelled_as_checked_now() {
        let mut r = rec("app.exe", r"C:\x\app.exe", 900, "1.2.3.4", 1, "TCP");
        r.signer = "Acme".into();
        assert_eq!(signature_words(&r).0, "\u{2714} SIGNED  Acme", "a live row is unchanged");
        r.verdict_reason = "replayed from the connection log \u{2014} the verdict at the time".into();
        assert!(signature_words(&r).0.contains("Acme (checked now, not when logged)"));
        r.signed = false;
        assert!(signature_words(&r).0.contains("UNSIGNED (checked now, not when logged)"));
    }

    #[test]
    fn ci_cmp_orders_ignoring_case() {
        assert_eq!(ci_cmp("Alpha", "alpha"), std::cmp::Ordering::Equal);
        assert_eq!(ci_cmp("alpha", "Beta"), std::cmp::Ordering::Less);
    }

    fn rec(name: &str, path: &str, pid: u32, remote: &str, lport: u16, proto: &str) -> ConnectionRecord {
        ConnectionRecord {
            key: ConnectionKey { protocol: proto.into(), owner: 0, local_addr: "10.0.0.2".into(), local_port: lport,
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
        assert_eq!(t.group_by, GroupBy::Program, "grouped by program by default");
        let order = t.display_order(&recs, &HashMap::new());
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
        t.group_by = GroupBy::None;
        let (items, groups) = t.build_items(&recs, &order, &HashSet::new());
        assert!(groups.is_empty());
        assert_eq!(items.len(), recs.len() + 1, "rows, then the key line");
        assert!(matches!(items.last(), Some(Item::Hint)));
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
        let order = t.display_order(&recs, &HashMap::new());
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
        // The app's fonts (the table draws with its named families).
        theme::apply_crt_theme(&ctx);
        let mut t = ConnectionTable::new();
        let (spark, frozen, hosts) = (HashMap::new(), HashSet::new(), HashMap::new());
        let tc = TableCtx { sparklines: &spark, frozen: &frozen, hosts: &hosts };
        let frame = |t: &mut ConnectionTable, keys: &[egui::Key]| {
            let events = keys.iter().map(|&key| egui::Event::Key {
                key, physical_key: None, pressed: true, repeat: false, modifiers: egui::Modifiers::NONE,
            }).collect();
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1600.0, 900.0))),
                events, ..Default::default()
            };
            let _ = ctx.run(input, |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| t.show(ui, &recs, &tc));
            });
        };
        frame(&mut t, &[]);
        // Display: Code (lone row) · ▼ chrome (2) · ▶ svchost (folded listeners).
        frame(&mut t, &[egui::Key::ArrowDown]);
        assert_eq!(t.selected.as_ref().map(|k| k.local_port), Some(50003), "first row");
        frame(&mut t, &[egui::Key::ArrowDown]);
        assert_eq!(t.selected_group.as_deref(), Some("chrome"), "then the chrome header");
        assert!(t.selected.is_none());
        frame(&mut t, &[egui::Key::ArrowLeft]);
        assert_eq!(t.group_state.get("chrome"), Some(&true), "\u{2190} folds it");
        frame(&mut t, &[egui::Key::ArrowDown]);
        assert_eq!(t.selected_group.as_deref(), Some("svchost"), "folded rows are skipped");
        frame(&mut t, &[egui::Key::ArrowRight]);
        assert_eq!(t.group_state.get("svchost"), Some(&false), "\u{2192} unfolds");
        frame(&mut t, &[egui::Key::ArrowRight]);
        assert_eq!(t.selected.as_ref().map(|k| k.local_port), Some(1901), "\u{2192} again steps into it");
        frame(&mut t, &[egui::Key::Space]);
        assert!(t.expanded.iter().any(|k| k.local_port == 1901), "Space opens the connection's detail");
        frame(&mut t, &[egui::Key::ArrowLeft]);
        assert_eq!(t.group_state.get("svchost"), Some(&true), "\u{2190} folds the program you're in");
        assert_eq!(t.selected_group.as_deref(), Some("svchost"), "and its header takes the selection");
        frame(&mut t, &[egui::Key::ArrowUp]);
        frame(&mut t, &[egui::Key::Enter]);
        assert_eq!(t.selected_group.as_deref(), Some("chrome"));
        assert_eq!(t.group_state.get("chrome"), Some(&false), "Enter toggles a header");
        // A family of two programs is not one program: F, B and T do nothing.
        frame(&mut t, &[egui::Key::F, egui::Key::B, egui::Key::T]);
        assert!(t.take_actions().is_empty());
        // On the lone Code row: E explains, T trusts, Enter inspects; B and K
        // without Administrator say so instead of failing quietly.
        frame(&mut t, &[egui::Key::ArrowUp]);
        frame(&mut t, &[egui::Key::E, egui::Key::T, egui::Key::B, egui::Key::K, egui::Key::Enter]);
        let acts = t.take_actions();
        assert!(acts.iter().any(|a| matches!(a, TableAction::Explain(_))));
        assert!(acts.iter().any(|a| matches!(a, TableAction::ToggleTrust(n) if n == "Code.exe")));
        assert_eq!(acts.iter().filter(|a| matches!(a, TableAction::NeedsAdmin(_))).count(), 2);
        assert!(acts.iter().any(|a| matches!(a, TableAction::Inspect(ip, _) if ip == "3.3.3.3")));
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
        let order = t.display_order(&recs, &HashMap::new());
        assert_eq!(order, vec![0]);
        assert_eq!(t.services[&7800].label, "SSDP Discovery");
        assert_eq!(t.services[&7800].full, "SSDP Discovery (SSDPSRV)");
    }

    #[test]
    fn search_tokens_and_words_all_have_to_match() {
        let q = Query::parse("proc:Chrome  port:443 cc:us org:google  video  port:");
        assert_eq!(q.procs, vec!["chrome"]);
        assert_eq!(q.ports, vec![443]);
        assert_eq!((q.ccs.clone(), q.orgs.clone(), q.words.clone()),
                   (vec!["us".to_string()], vec!["google".to_string()], vec!["video".to_string()]));
        assert!(Query::parse("  ").is_empty());
        let mut a = rec("chrome.exe", "", 10, "8.8.8.8", 50001, "TCP");
        a.geo.country_code = "US".into();
        a.geo.asn = "AS15169 Google LLC".into();
        let b = rec("Code.exe", "", 12, "1.1.1.1", 50003, "TCP");
        let recs = vec![a, b];
        let mut hosts = HashMap::new();
        hosts.insert("8.8.8.8".to_string(), "dns.google".to_string());
        let mut t = ConnectionTable::new();
        for (s, want) in [("proc:chrome", vec![0]), ("port:443 proc:code", vec![1]), ("cc:us", vec![0]),
                          ("org:google", vec![0]), ("dns.goo", vec![0]), ("proc:chrome cc:de", vec![]),
                          ("port:abc", vec![])] {
            t.search = s.into();
            assert_eq!(t.display_order(&recs, &hosts), want, "{}", s);
        }
    }

    #[test]
    fn the_chips_count_every_connection_once() {
        let mut recs = vec![
            rec("a.exe", "", 10, "1.1.1.1", 1, "TCP"),
            rec("b.exe", "", 11, "", 2, "UDP"),
            rec("<exited>", "", 12, "2.2.2.2", 3, "TCP"),
            rec("c.exe", "", 13, "3.3.3.3", 4, "TCP"),
            rec("d.exe", "", 14, "4.4.4.4", 5, "TCP"),
            rec("e.exe", "", 15, "5.5.5.5", 6, "TCP"),
        ];
        recs[3].evidence.routine = true;
        recs[4].classification = Classification::Friend;
        recs[5].classification = Classification::Foe;
        let chips = [FilterMode::FoesOnly, FilterMode::Unexplained, FilterMode::Routine, FilterMode::FriendsOnly, FilterMode::Listening];
        for r in &recs {
            assert_eq!(chips.iter().filter(|f| f.matches(r)).count(), 1, "{}", r.process_name);
        }
        assert_eq!(recs.iter().filter(|r| FilterMode::Unexplained.matches(r)).count(), 2, "named + unnamed unknowns");
    }

    #[test]
    fn grouped_by_the_other_end_owners_doors_and_your_network_fold_apart() {
        let mut recs = vec![
            rec("chrome.exe", "", 10, "8.8.8.8", 1, "TCP"),
            rec("Code.exe", "", 12, "8.8.4.4", 2, "TCP"),
            rec("svchost.exe", "", 13, "", 3, "UDP"),
            rec("svchost.exe", "", 13, "", 4, "UDP"),
            rec("nas.exe", "", 14, "192.168.1.5", 5, "TCP"),
            rec("nas.exe", "", 14, "192.168.1.6", 6, "TCP"),
        ];
        recs[0].geo.asn = "AS15169 Google LLC".into();
        recs[1].geo.asn = "AS15169 Google LLC".into();
        let mut t = ConnectionTable::new();
        t.group_by = GroupBy::Remote;
        let order = t.display_order(&recs, &HashMap::new());
        let (_, groups) = t.build_items(&recs, &order, &HashSet::new());
        let g = groups.iter().find(|g| g.key == "google llc").expect("owner group");
        assert_eq!((g.title.as_str(), g.members.len(), g.names.len()), ("Google LLC", 2, 2));
        assert!(g.remote && !g.single_program(), "an owner is not a program");
        assert_eq!(groups.iter().find(|g| g.key == LISTEN_KEY).map(|g| g.title.as_str()), Some("open doors"));
        assert_eq!(groups.iter().find(|g| g.key == LAN_KEY).map(|g| g.members.len()), Some(2));
        assert_eq!(org_name("AS15169 Google LLC"), "Google LLC");
        assert_eq!(org_name("Akamai"), "Akamai");
    }

    #[test]
    fn columns_keep_their_order_and_the_required_ones() {
        let mut t = ConnectionTable::new();
        assert_eq!(t.columns, Column::defaults());
        t.set_column(Column::PID, true);
        t.set_column(Column::Local, true);
        t.set_column(Column::Program, false);
        assert_eq!(t.columns, vec![Column::Status, Column::Program, Column::Who, Column::Port, Column::Local,
                                   Column::State, Column::Data, Column::Age, Column::PID]);
        t.sort.column = Column::PID;
        t.set_column(Column::PID, false);
        assert_eq!(t.sort.column, Column::Status, "a hidden column can't stay the sort");
        for c in Column::all() { assert_eq!(Column::from_tag(c.tag()), Some(*c)); }
        assert_eq!(short_age(42.0), "42 s");
        assert_eq!(short_age(3.0 * 3600.0 + 5.0), "3 h");
        assert_eq!(short_bytes(1_258_291), "1.2 MB");
        assert_eq!(short_bytes(81_920), "80 KB");
    }

    #[test]
    fn row_service_says_how_sure_it_is() {
        let one = SvcInfo::from_services(&[crate::core::services::Service { name: "SSDPSRV".into(), display: "SSDP Discovery".into() }]);
        let many = SvcInfo::from_services(&[
            crate::core::services::Service { name: "RpcSs".into(), display: "Remote Procedure Call (RPC)".into() },
            crate::core::services::Service { name: "DcomLaunch".into(), display: "DCOM Server Process Launcher".into() }]);
        let tag = "Remote Procedure Call (RPC)".to_string();
        assert_eq!(row_service(Some(&many), Some(&tag)), Some(RowService { label: tag.clone(), exact: true }), "Windows' tag wins");
        assert_eq!(row_service(Some(&one), None), Some(RowService { label: "SSDP Discovery".into(), exact: true }));
        let r = row_service(Some(&many), None).unwrap();
        assert!(!r.exact && r.label.starts_with("one of: "), "{:?}", r);
        assert_eq!(row_service(None, None), None);
        assert_eq!(services_words(&[]), None);
        assert_eq!(services_words(&["A".into()]).as_deref(), Some("A"));
        assert_eq!(services_words(&["A".into(), "B".into()]).as_deref(), Some("A and B"));
        assert_eq!(services_words(&["A".into(), "B".into(), "C".into(), "D".into()]).as_deref(), Some("4 Windows services (A, B +2)"));
    }
}
