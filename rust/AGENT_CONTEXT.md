# ThoughtSlayer — Agent Context Reference

> **Public copy.** This is the maintainer's architecture map. It sometimes cites design
> notes (`*_PLAN.md` other than `WFP_KERNEL_PLAN.md`, `SESSION_HANDOFF.md`) that are not
> part of the public repository; the code and this file are the reference.

## Project Summary

ThoughtSlayer is a Windows-native network sentinel: a real-time connection monitor with a
CRT-styled, frameless, transparent egui UI. It sniffs active TCP connections, classifies
IPs against threat-intel blocklists and a friends/foes database, performs GeoIP lookups,
and presents everything in a live scrollable table with alerts, a history log, a world map,
and a timeline tab.

Written in Rust; all of it lives in `rust/`. (An early Python prototype was removed on
2026-06-28.)

---

## Repository Layout

```
rust/                     ← Active Rust project (this is everything)
  Cargo.toml
  build.rs                ← winres icon + requireAdministrator manifest (bin-only, via /MANIFESTUAC)
  src/
    lib.rs                ← library crate root — declares all modules (so `cargo test` works)
    main.rs               ← thin bin: eframe entry point, viewport, uses `thoughtslayer::app`
    app.rs                ← ThoughtSlayerApp struct, eframe::App impl (~17 000 lines)
    core/                 (this tree lists only part of core/; `core/mod.rs` declares every module)
      away.rs             ← AWAY: after 10+ min with no input, one line on what went online (pure; caller feeds idle time)
      beacon.rs           ← Check-ins on a clock inside one long connection (evidence fact, never an alarm)
      behavior.rs         ← UEBA: per-process destination/timing baseline + anomaly score (BehaviorAnalyzer)
      connection_log.rs   ← Rolling history of closed connections (ConnectionLog)
      correlation.rs      ← Kill-chain correlation: signals → ranked ATT&CK incidents (CorrelationEngine)
      canary.rs           ← Canary DNS names: generation, matching, rate-limit, opt-in decoy files
      deception.rs        ← Active deception: honeyport tripwires + canary names (DeceptionEngine, opt-in)
      dns.rs              ← Reverse-DNS worker (getnameinfo). User switch in ACTIONS → TOOLS (data/reverse_dns.json; an unreadable file means OFF); `sent` counts real lookups
      dns_exfil.rs         ← DNS tunneling/exfil detection (DnsExfilDetector) + DGA burst (DgaDetector)
      dns_provenance.rs   ← Which process resolved which IP; DIRECT-IP egress (DnsProvenance); seeds Windows' DNS cache at start
      driver_service.rs   ← Install/start/stop/remove the `ts_wfp.sys` kernel service via SCM FFI (WFP_KERNEL_PLAN Phase A)
      exfil.rs            ← Per-process upload:download baseline; EXFIL inversion (ExfilDetector)
      field_guide.rs      ← Field Guide content (ENTRIES incl. Common programs), lookups (for_signal/for_message/for_state/for_process), describe_incident, search, HTML export
      action_center.rs    ← Action Center: build_cases, Action + Risk, actions_for, Dismissals, History (undo), is_protected_process
      file_intel.rs       ← Background signature + SHA-256 worker; file_meta staleness fingerprint
      signer_ledger.rs    ← Per-path hash + publisher ledger; BINARY-SWAP (SignerLedger)
      etw.rs               ← ETW kernel network telemetry: Kernel-Network + DNS-Client (EtwMonitor)
      firewall.rs         ← Blocks (through `wfp.rs`; netsh for doors and as fallback), kicks, rule list (FirewallManager / FirewallWorker)
      wfp.rs              ← Windows Filtering Platform filters: session (automatic) and persistent (yours) blocks; an automatic one never replaces a lasting one
      muzzle.rs           ← MUZZLED: block filters on security software or this app, read every 2 min (read-only, needs admin)
      soak.rs             ← Totals for the preview's `soak` run: ROUTINE share, programs NEW TODAY
      autostart.rs        ← Start with Windows: opt-in scheduled task, Program Files copies only
      geo.rs              ← MaxMindDB GeoIP wrapper (GeoLocator)
      ghost.rs            ← GHOST-THREAD: a connect by a thread that started outside every image (Winsock-AFD events); `thread_start` / `start_mem` also name the thread that opened a browser's password store (P-3)
      honeypot.rs         ← Honeypot scoring (HoneypotDetector / IPScore)
      ioc.rs              ← Offline IOC store: hash/domain/ASN/JA3 feeds from data/iocs/ (IocStore)
      ioctl.rs            ← The kernel ↔ user-mode IOCTL wire format for `ts_wfp.sys` (single source of truth)
      kernel_link.rs      ← User-mode half of the WFP driver link: blocking event pump on its own thread (KernelLink)
      lan.rs              ← LAN asset inventory: GetIpNetTable2 neighbor poll + OUI lookup (LanMonitor)
      lateral_movement.rs ← Lateral movement detector (private subnet sweeps)
      models.rs           ← ConnectionKey, ConnectionRecord, Classification, GeoInfo
      mod.rs
      playbook.rs         ← SOAR-lite response playbooks (PlaybookEngine, dry-run + kill-switch)
      port_baseline.rs    ← Learned per-process remote-port baseline (deviation alerts, persisted)
      prevalence.rs       ← Rarity: networks new to the whole PC, plus each signed publisher's learned networks (`prevalence.json`); never vouches
      process_policy.rs   ← Per-process allow/deny rule engine; a child is held to every policied ancestor (`check_inherited`), Windows/shell processes pass nothing down
      process_resolver.rs ← PID→process-name/path/signature resolver; parent snapshot with creation times (`NtQuerySystemInformation`, `check_live`, `walk_parents`); command line, version info
      replay.rs           ← G7 time scrubber, pure: connections open at a moment from the connection log (`open_at`, `histogram`, `verdict_then`, `identity_then`)
      rule_engine.rs      ← Temporal + statistical behavioural rules (RuleEngine)
      scan_detector.rs    ← Port-scan / IP-sweep detection
      service_identity.rs ← Which Windows service owns a svchost socket, and who wrote its code (ServiceDll + signature); evidence fact for hidden code (T1543.003)
      shape.rs            ← Traffic shape: who spoke first on 443/80 (evidence fact, from ETW timestamps)
      signal.rs           ← Security-signal bus: typed detections + MITRE ATT&CK map (SecuritySignal/SignalLog)
      sniffer.rs          ← GetExtendedTcpTable/UdpTable poll sniffer, IPv4+IPv6, TCP+UDP (Sniffer)
      threat_intel.rs     ← Blocklist loader + IP membership + Spamhaus ASN-DROP (ThreatIntel)
      tracker.rs          ← Classification engine; friends/foes DB (ConnectionTracker)
    ui/
      alerts.rs           ← AlertPanel: scrollable alert list with context menus
      connection_table.rs ← ConnectionTable: sortable, filterable, grouped live table
      crt.rs              ← CRT visual effects: BootAnimation, PhosphorTitleBar,
                             SignalMeter, paint_scanlines, paint_hazard_border
      graph.rs            ← GraphLayout: force-directed layout engine for the Graph tab
      mod.rs
      theme.rs            ← Color constants, classification colors, style applicator
      world_map.rs        ← Embedded Natural-Earth map texture (lazy-decoded)
    utils/
      mod.rs
      net.rs              ← format_duration, IP utility helpers, normalize_ip
      sound.rs            ← kernel32::Beep alert cues (foe / honeypot / friend) — NOT a stub
  assets/
    middlefinger.png      ← Title bar mascot icon
    ThoughtSlayer.ico
  data/                   ← Runtime data (NOT compiled in, except oui_prefixes.tsv)
    friends.json          ← Persisted friends/foes IP database
    blocklists/           ← Downloaded threat-intel .netset / .txt files
    lan_devices.json      ← Persisted LAN device roster (MAC -> first/last-seen/vendor/label/trusted)
    oui_prefixes.tsv      ← Curated MAC-OUI vendor table, embedded via include_str! (lan.rs)
```

---

## Dependencies (Cargo.toml)

| Crate | Version | Purpose |
|---|---|---|
| `eframe` | 0.28 | Window + rendering framework (egui 0.28 bundled) |
| `serde` + `serde_json` | 1 | JSON serialization for state persistence |
| `maxminddb` | 0.24 | GeoLite2-City.mmdb GeoIP lookups |
| `ipnet` | 2 | CIDR / netmask matching for blocklists |
| `rand` | 0.8 | Boot animation randomness, sparkline jitter |
| `chrono` | 0.4 | Timestamps (clock feature) |
| `image` | 0.25 (png only) | PNG texture loading for mascot icon |
| `tray-icon` | 0.19 | Windows system tray integration |
| `log` + `env_logger` | 0.4 / 0.11 | Logging |

### What is NOT available
- **No `egui_extras`** — use `egui::Grid` + custom scroll for table layouts.  
  Do NOT add `TableBuilder` or `egui_extras::Table`.
- **No `regex`** — string parsing is manual. Do not add the regex crate.
- **No `tokio`** — async is done via `std::thread` + `std::sync::mpsc` channels.

---

## Architecture

### Data Flow

```
OS (netstat/netsh)
    │  poll every ~200ms (burst: ~50ms)
    ▼
Sniffer  ──► raw ConnectionRecord entries
    │
    ▼
ConnectionTracker.update()
  • classifies each IP (Friend / Foe / Unknown)
  • consults ThreatIntel for blocklist hits
  • consults ProcessPolicyEngine for policy violations
  • feeds ScanDetector + LateralMovementDetector
  • emits alert strings
    │
    ▼
ThoughtSlayerApp.poll_sniffer()   (called every frame from eframe::App::update)
  • merges records into self.records / self.record_map
  • pushes alerts to self.alerts (AlertPanel)
  • pushes toasts to self.toasts (Vec<ToastEntry>)
  • updates self.conn_history sparklines
  • saves periodic state to disk
    │
    ▼
eframe::App::update()  (60fps render loop)
  • builds panels: TitleBar → Toolbar → StatusBar → BottomTabs → CentralPanel
  • renders via egui
```

### Panel Layout (z-order, top to bottom)

1. `TopBottomPanel::top("title_bar")` — PhosphorTitleBar (drag-to-move, min/max/close)
1b. `TopBottomPanel::top("elevation_warning")` — amber banner, shown ONLY when `!is_elevated`
2. `TopBottomPanel::top("toolbar")` — filter combo, GROUP toggle, search, connection stats
3. `TopBottomPanel::bottom("status_bar")` — signal meter, poll mode, uptime, geo/honeypot stats
**Top-level view** (`MainView` enum, `view` field; toolbar has DASHBOARD | MONITOR tabs):
- `MainView::Dashboard` (default): the CentralPanel is the full-window **dashboard hub**
  (`show_dashboard_tab`) and the bottom-tabs panel is NOT shown. **Redesigned 2026-07-10** into a
  deterministic, hierarchical grid (free fns `dash_card`/`dash_col_w`/`dash_hero`/`dash_stat`/
  `dash_sparkline`/`dash_stacked_bar`):
  - **Row 0 — SYSTEM STATUS hero band** (full width): a posture verdict (● SECURE / ▲ ELEVATED /
    ◉ THREAT ACTIVE, derived from foes+incidents+alerts) + one-line summary on the left, and a
    **live connection-rate sparkline** on the right (area-under-line, current + peak).
  - **Row 1 — KPI cards** (5): CONNECTIONS / THREATS / DEFENSES / INTEL & IOC / SYSTEM.
  - **Row 2 — insight cards** (3): TOP INCIDENT / TOP TALKERS (bars) / RECENT SIGNALS.
  - **Row 3 — composition** (2): TRAFFIC COMPOSITION (classification + protocol stacked bars) /
    TOP ORIGINS (per-country bars).
  - Each card is an `egui::Frame` with a left **accent bar** (semantic color). The sparkline is fed
    by a `rate_history: VecDeque<f32>` ring sampled once/second in `update()`. Snapshots all state
    and defers button actions via `Cell<bool>` so no `self` borrow is held while rendering.
  - **Responsive flow-wrap grid (2026-07-10):** rows 1–3 are built with `dash_flow_row`, not a
    fixed `ui.horizontal` — NOT `horizontal_wrapped`, which mis-measured framed content and silently
    dropped the bottom 3 cards off-screen (the original bug). `dash_flow_row`/`dash_flow_cols`
    (near `dash_col_w`) pick the largest column count whose `dash_col_w` stays above a per-row
    minimum tile width (KPI 170px, insight 220px, composition 260px) and wrap the overflow onto
    additional rows sharing the same column width, instead of squeezing tiles unreadably thin or
    letting them run off the window.
  - **Width caps + centering (2026-07-11):** `dash_flow_row` also caps each column at a max width
    (KPI 260px, insight 380px, composition 480px) and centers the row when the cap kicks in — on an
    ultra-wide window 5 KPI cards no longer stretch into vast, unbalanced-looking boxes.
  - **Adaptive vertical density (2026-07-11):** the fixed-column-count fix above didn't touch the
    *vertical* axis — on a short window the bottom composition row still ran past the visible area,
    clipped against the status bar, and relying on scroll alone to reach it wasn't good enough (the
    user had to ask twice). `show_dashboard_tab` now computes `density = (available_height /
    natural_comfortable_height).clamp(0.62, 1.0)` **before** entering the `ScrollArea` (using the
    outer `ui`, not the scroll area's own — bounded correctly to the actual panel rect, unlike a
    `ScrollArea`'s inner content ui which reports an effectively-unbounded height since content can
    scroll) and scales the KPI/insight/composition rows' card `min_height` and the inter-row `gap`
    by it together. The hero band is deliberately excluded — it hand-paints text at absolute pixel
    offsets tuned for one fixed size, so scaling it risked overlapping text for a ~9%-of-budget
    saving; not worth the risk. Because `ui.set_min_height` only sets a *minimum*, a card's actual
    content (never touched by density) always wins if it needs more room than the scaled minimum —
    so at the density floor, worst case is "still a little content-sized," never clipped or
    overlapping. The `ScrollArea` (`AlwaysVisible` scrollbar) remains as the guaranteed fallback for
    whatever an extreme window size still can't fit.
- `MainView::Monitor`: the classic view —

4. `TopBottomPanel::bottom("bottom_tabs_v3")` (MONITOR view only) — tab bar +
   ALERTS/INCIDENTS/LOG/MAP/GRAPH/TIMELINE/DEVICES content. **Height is self-managed** (`bottom_panel_h` field +
   `.exact_height()` + a custom `allocate_exact_size` drag grip at the top edge) instead of egui's
   `resizable`, which did not persist reliably across tabs with differently-filling content.
5. `CentralPanel` — live ConnectionTable
6. `Order::Foreground` layer — scanlines overlay + hazard tape border
7. `egui::Window("inspect_panel")` — floating IP detail panel (when IP selected)
8. `egui::Area` per toast — corners, `Order::Tooltip`

---

## ThoughtSlayerApp Fields Reference

```rust
// Core engines
sniffer:          Sniffer          // polls OS for active connections
tracker:          ConnectionTracker // classification + friends/foes + alerts
geo:              GeoLocator       // MaxMindDB wrapper
resolver:         ProcessResolver  // PID→name/path/sig, LRU-cached
firewall:         FirewallManager  // adds/removes Windows Firewall rules
conn_log:         ConnectionLog    // rolling history of closed/past connections

// Active connections snapshot
records:          Vec<ConnectionRecord>
record_map:       HashMap<ConnectionKey, usize>  // key → index into records

// UI components
title_bar:        PhosphorTitleBar
table:            ConnectionTable
alerts:           AlertPanel
boot:             BootAnimation
signal:           SignalMeter
bottom_tab:       BottomTab        // enum: Alerts | Log | Map | Graph | Timeline
is_elevated:      bool             // false → firewall/kick/full-resolution disabled; shows banner

// Map state
map_zoom:         f32              // 0.2..20.0, starts at 1.0
map_pan:          egui::Vec2       // pixel pan offset from center, clamped

// Toast notifications
toasts:           Vec<ToastEntry>
toast_next_id:    u64              // monotonic counter for unique Area IDs

// Background operations
blocklist_rx:     Option<Receiver<BlocklistMsg>>  // Some while downloading

// Inspect panel
inspect_target:   Option<(String, String)>  // (remote_ip, process_name)

// Detectors / engines
scan_detector:    ScanDetector
lateral_detector: LateralMovementDetector
rule_engine:      RuleEngine

// Stats / timing
data_dir:         PathBuf
total_seen:       u64
frame_count:      u64
last_state_save:  f64
session_start:    f64
conn_rate_window: VecDeque<f64>
proc_timeline:    HashMap<String, (f64, f64)>
conn_history:     HashMap<String, VecDeque<u32>>  // sparklines
conn_tick_counts: HashMap<String, u32>
last_sparkline_tick: f64

confirm_clear:    bool   // pending destructive-clear confirmation
```

---

## Key Methods in app.rs

| Method | Lines (approx) | Purpose |
|---|---|---|
| `ThoughtSlayerApp::new` | ~230 | Constructor; initializes all fields |
| `poll_sniffer` | ~400 | Runs every frame; processes new/removed connections |
| `handle_actions` | ~600 | Dispatches TableAction/BlocklistMsg from prev frame |
| `push_toast` | ~374 | Pushes a new ToastEntry with unique id |
| `show_toasts` | ~745 | Renders floating toast Areas (Order::Tooltip) |
| `eframe::App::update` | ~973 | Main render loop: panels, tab dispatch |
| `show_log_tab` | ~1599 | Connection history log (ScrollArea + Grid) |
| `show_map_tab` | ~1850 | Equirectangular world map with zoom/pan |
| `show_timeline_tab` | ~2315 | Per-process timeline bars |
| `show_inspect_panel` | ~2800 | Floating IP detail window |
| `reload_intel` | ~2637 | Reloads blocklists + friends + policies from disk |

---

## Widget ID Rules (egui 0.28)

All `ScrollArea` instances MUST have an explicit `.id_source("unique_name")` to prevent
egui's auto-ID collision detection from triggering the "First/Second use of widget ID XXXX"
debug overlay.

Current explicit IDs:
- `alerts_scroll` — `AlertPanel::show()` in `ui/alerts.rs`
- `conn_table_scroll` — `ConnectionTable::show()` in `ui/connection_table.rs`
- `log_tab_scroll` — `show_log_tab()` in `app.rs`
- `timeline_scroll` — `show_timeline_tab()` in `app.rs`

- `pending_actions` field is now `pub` on `ConnectionTable` (enables map tab to push actions directly)

Other explicit IDs:
- `"conn_search"` — TextEdit in toolbar
- `"filter_combo"` — ComboBox in toolbar
- `"scanlines"` — Layer for scanlines painter
- `"boot_border"` — Layer for hazard border during boot
- `"confirm_clear_dlg"` — Window for clear confirmation
- `"inspect_panel"` — Window for IP inspect panel
- Toast Areas: `Id::new(("toast_area", id))` per toast (unique via `toast_next_id`)
- Toast X buttons: `Id::new(("toast_x", id))` per toast

---

## Map Tab — Equirectangular Projection

(Current as of 2026-09-27; `app.show_map_tab`.)

```
view      = the whole allocated rect ("cover" fit — no letterbox)
cover_w   = max(view.w, view.h * 2)     // zoom 1.0 = the world exactly covers the view
world_w   = cover_w * map_zoom,  world_h = world_w / 2
map_center = (lon0, lat0) in degrees    // the view is anchored by its centre, survives resizes

ll(lat, lon) = ( view.cx + (lon - lon0) / 360 * world_w,
                 view.cy - (lat - lat0) / 180 * world_h )
```

- Zoom: `min_zoom`..24×, wheel ≈ 1.16× per notch, the lon/lat under the pointer stays put; the
  centre is clamped so the world keeps covering the view.
- The basemap PNG (equirectangular, 7680×3840 + smaller levels), the Natural Earth coastlines/borders
  and every marker all go through the same `ll`, so they line up by construction.
- Graticule every 15°, the equator brighter.
- Arcs are quadratic curves bowed by `ghost_trails::ARC_BEND` × length (no pixel clamp), so their
  shape is the same at every zoom.
- Markers are GeoIP points (`core::geo`, embedded GeoLite2). No-city points are flagged ≈ and the
  hover gives GeoIP's accuracy radius; `geo::tests::geo_audit_prints` (ignored) audits the live log.

**HOME node:** from `data/home_location.json` (latitude/longitude). If none is valid, an estimate
from the OS timezone is written there as an editable template (and said at startup). On first map
open the view centres on HOME.

---

## Graph Tab — Force-Directed Connection Topology

`app.rs::show_graph_tab` renders a live topology graph: **HOME → process → remote-IP**,
with an optional country tier (IP → country) toggled by the on-canvas `GEO` button.
IP nodes are coloured by classification; foe / intel-hit endpoints get a red ring; ASN org
+ country appear on hover. Layout physics live in `ui/graph.rs::GraphLayout` (a pure
spring-electrical engine — repulsion + edge springs + gravity + damping; HOME pinned at the
world origin). Node positions persist across frames in `GraphLayout.nodes`; departed nodes
are dropped on each `step()`.

- **Interaction:** scroll = zoom-toward-cursor (0.25×–4×), drag background = pan, drag a node
  = reposition (pinned during the drag), left-click any node = **focus** its 1-hop neighbourhood
  (toggle; empty-canvas click or RESET clears), left-click an IP additionally opens the inspect
  panel, right-click an IP = mark friend/foe / block / copy (pushed as `TableAction`s via
  `table.pending_actions`).
- **Node budget:** `graph::MAX_NODES` (300). The newest-by-`last_seen` public IPs are kept;
  the overlay reports how many were hidden.
- **Coordinate spaces:** world (offsets from HOME at origin) → screen = `world*zoom + center + pan`.
- **Phosphor render pass (Phase 1, 2026-07-10).** The draw is done with a raw `egui::Painter`
  (no additive blend), so the "living telemetry" look is faked by small tested free helpers in
  `app.rs` (`graph_glow`/`graph_heat`/`graph_hash`/`graph_flow_param`/`graph_edge_width`/
  `graph_neighborhood`, unit-tested in `app::tests`):
  - **Bloom** — `graph_glow` stacks translucent circles under the core; applied to HOME (green)
    and live foe IPs (red), scaled by heat/focus.
  - **Heat decay** — `graph_heat(now, last_seen)` fades node fill + edge alpha from 1.0 to a 0.28
    floor over `GRAPH_HEAT_WINDOW_SECS` (90 s); HOME is always full. `GMeta.last_seen` aggregates
    the max `last_seen` over a node's records.
  - **Weighted edges** — edges are now a `HashMap<(String,String), u32>` weight map; thickness
    (`graph_edge_width`, 0.5–3.0) and alpha scale with connection count.
  - **Directional flow** — a phosphor dot travels parent→child per edge (phase-offset by
    `graph_hash`, wrapped by `graph_flow_param`, `GRAPH_FLOW_SPEED`) plus a `convex_polygon`
    arrowhead at the target; skipped when stale, focus-dimmed, or in `lite` mode (>220 nodes).
  - **Focus mode** — `graph_focus: Option<String>`; the focused node + neighbours stay bright,
    everything else dims to `DIM` (0.15). Reads last frame's focus to avoid a borrow tangle.
  - `step()` still takes plain `(String,String)` pairs (`edge_pairs` projected from the weighted
    `edge_vec`).
- **Enrichers (Phase 2, 2026-07-10).** All Phase-2 items from `GRAPH_UPGRADE_PLAN.md` are now in,
  with more tested free helpers (`graph_heat_ramp`/`graph_smoothstep`/`graph_convex_hull`/
  `graph_polygon_area`/`graph_fit_view`, in `app::tests`):
  - **HEAT color mode** — on-canvas `HEAT` button (below `GEO`, `graph_color_heat`) recolors IP
    nodes by connection count via `graph_heat_ramp` (gray→yellow→red) instead of classification.
  - **Threat rings + pulse** — IP nodes carry `GMeta.honeypot`/`policy`; nested rings at r+2/+4/+6
    (foe red / honeypot magenta / policy blue). Live foes **pulse** (`sin(t·3)`). Legend shows
    honeypot/policy counts.
  - **Spawn-in** — new node ids scale 0→1 over ~0.4 s via `graph_smoothstep`, keyed off an
    app-side `graph_seen: HashMap<String,f64>` (pruned of departed ids each build).
  - **Cluster islands** — faint per-country convex-hull backdrop (`graph_convex_hull` gift-wrap +
    `graph_polygon_area` sliver reject <400; padded, stable 8-color palette; `GMeta.cc` grouping).
    Drawn behind edges, skipped in lite-mode.
  - **Median-clamp + fit** — `ui/graph.rs` gained `clamp_outliers` (in `step`: pull nodes past
    1.8×median distance back, HOME/pinned exempt) and `bounds()`. The **FIT VIEW** button (was
    RESET) frames the whole graph via `graph_fit_view`. (Auto-fit-on-build was evaluated and
    dropped — fitting unsettled seed positions on frame 1 mis-zoomed.)
  - **Culling + lite-mode** — draw loops skip nodes/edges outside `rect.expand(24)`; `lite`
    (>220 nodes) drops flow dots, hulls, and all labels.

---

## Signal Bus + Deception + UEBA + Correlation + SOAR + Zero-Trust + IOC (v2 program)

First increments of the v2 roadmap (`rust/ROADMAP.md`). All additive; the classification
hot-path is unchanged.

- **`core/ioc.rs` + `utils/hash.rs` — offline IOC / binary-hash (#8).** `IocStore` ingests
  `data/iocs/*` via a universal tokeniser (classify each token by shape → SHA-256 / domain / AS# /
  JA3), which transparently handles STIX 2.x patterns, MISP CSV, and plain lists; a strict
  `looks_like_domain` keeps IP literals + STIX structural tokens out of the domain set. `hash_hit` /
  `domain_hit` (subdomain-aware) / `asn_hit` / `ja3_hit` (JA3 reserved for #6, only from `*ja3*`
  files). `utils/hash.rs::sha256_file` hashes the process binary via **Windows BCrypt FFI** (no crypto
  crate; size-capped 128 MiB), cached permanently by path in `app.exe_hash_cache` (mirrors the
  resolver sign-cache). Wired in `process_sniffer` right after ASN-DROP (before the record is built,
  while `proc_path` is still available): binary-hash → domain (dns_cache) → ASN, first hit → Foe +
  `is_intel_hit` + `IocHashHit` signal (T1588, sev 95). The foe-verdict IntelHit recorder now excludes
  both `asn-drop` and `ioc` reasons to avoid double-signalling. IPs stay in the blocklist path.

- **`core/lan.rs` — LAN asset inventory + rogue-device detection (#9).** `LanMonitor` polls the OS IP
  neighbor (ARP/NDP) table via `GetIpNetTable2` (iphlpapi.dll) every ~45s in `update()` — passive,
  no packets sent. The FFI struct (`MibIpNetRow2`) was written against the installed Windows
  10.0.26100.0 SDK `netioapi.h`, not reconstructed from memory: field order is
  `SOCKADDR_INET, NET_IFINDEX, NET_LUID, PhysicalAddress[32], PhysicalAddressLength,
  NL_NEIGHBOR_STATE, Flags-union, ReachabilityTime-union` (NOT the more "obvious" LUID-before-index
  order) = 88 bytes on x64, asserted by `mib_ipnet_row2_size_matches_sdk_layout` so any future ABI
  drift fails a test instead of silently misreading MACs. `MIB_IPNET_TABLE2`'s row array starts at
  byte offset **8**, not 4 — the compiler pads `NumEntries` to align the 8-byte-aligned row type.
  `oui_vendor()` looks up the first 3 octets in an embedded, deliberately small curated table
  (`data/oui_prefixes.tsv` — virtualization NICs + Raspberry Pi only; unmatched prefixes show
  "unknown" rather than a guessed vendor). `is_locally_administered()` flags randomized MACs (modern
  phones rotate per network) so they don't re-alert as "new" every time. First-seen MAC → emits the
  already-defined `SignalKind::NewLanDevice` (T1046, sev 40) via `emit_signal`. Persisted roster
  `data/lan_devices.json`. **Baseline (2026-09-29):** on an empty roster (fresh install), the first
  non-empty poll learns the devices already on the network silently (`LanMonitor::absorb`), and the app
  posts one Info line, "Learned the N devices already on your network". Before this, every fresh install
  opened on a false ELEVATED RISK. New **DEVICES** bottom tab (`show_devices_tab`) — grid of
  MAC/IP/vendor/first-seen/last-seen + a trust toggle button. **Known, documented limitation:**
  passive discovery only (no active ping sweep) and no `GetAdaptersAddresses` self-NIC exclusion —
  acceptable because the neighbor table is other-hosts-only in practice.

- **`core/etw.rs` — ETW kernel network telemetry (#1) + `core/dns_exfil.rs` — DNS tunneling/exfil
  detection (#5).** Raw FFI (no `ferrisetw`, per explicit user decision when offered — the roadmap's
  own recommendation was to prototype with it first). `EtwMonitor` runs a private real-time ETW
  session over two built-in manifest providers: **Microsoft-Windows-Kernel-Network**
  (`7dd42a49-5329-4832-8dfd-43d979153a88`, per-flow TCP/UDP v4+v6 send/recv byte deltas +
  connect/disconnect) and **Microsoft-Windows-DNS-Client** (`1c95126e-7eea-49a9-a3fe-a378b03ddb4d`,
  forward query + answers via **event 3020**, not the more commonly-cited 3008 — 3020 carries
  `QueryResults` *and*, from schema version 1+, an explicit `ClientPID` that 3008 lacks; the plain
  `EVENT_HEADER.ProcessId` is usually the shared `svchost.exe` DNS-Client service, not the real
  caller, which is why `ClientPID` is preferred whenever present).
  - **FFI verification method (important precedent for future ETW/Win32 work):** every
    `#[repr(C)]` struct (`WnodeHeader`/`EventTraceProperties`/`EventDescriptor`/`EventHeader`/
    `EtwBufferContext`/`EventRecord`/`EventTraceLogfileW`/`EnableTraceParameters`/
    `PropertyDataDescriptor`) was checked against the installed Windows 10.0.26100.0 SDK headers by
    **compiling a small C probe with `cl.exe`** (found under
    `Program Files (x86)\Microsoft Visual Studio\...\VC\Tools\MSVC\...\bin\Hostx64\x64\cl.exe`) that
    prints `sizeof`/`offsetof` for each struct/field, rather than trusting hand arithmetic — first
    instinct on `EVENT_TRACE_LOGFILEW`'s embedded `EVENT_TRACE`/`TRACE_LOGFILE_HEADER` regions would
    have been risky to hand-derive (280+88 bytes of legacy padding). Event *field names*
    (PID/size/daddr/saddr/dport/sport for Kernel-Network; QueryName/QueryResults/ClientPID for
    DNS-Client) were read live off this machine's registered provider manifests via
    `wevtutil gp <provider> /ge:true /gm:true` and PowerShell's
    `System.Diagnostics.Eventing.Reader.ProviderMetadata` (`.Events[i].Template` gives the exact XML
    field list per event ID/version) — not recalled from memory.
  - **Session lifecycle:** `StartTraceW` (embedded-`LoggerName`-offset buffer via `PropsBuf`, backed
    by `Vec<u64>` for guaranteed 8-byte alignment — `Vec<u8>` only guarantees 1-byte alignment, which
    `EventTraceProperties`'s `u64` members violate) → orphan-session recovery
    (`ControlTraceW(EVENT_TRACE_CONTROL_STOP)` + retry on `ERROR_ALREADY_EXISTS`) → `EnableTraceEx2`
    per provider (best-effort; one failing doesn't sink the session) → `OpenTraceW`/`ProcessTrace` on
    a dedicated worker thread (mirrors `Sniffer`'s shape exactly) → `TdhGetPropertySize`/
    `TdhGetProperty` **by name** (no `TdhGetEventInformation`/`TRACE_EVENT_INFO` walk — the field
    names are already known from the live manifest query, so a full schema walk is unnecessary
    complexity). `EVENT_TX: Mutex<Option<Sender<EtwEvent>>>` is a process-global static (simpler and
    more obviously lifetime-safe than threading a context pointer through
    `EVENT_TRACE_LOGFILEW.Context` → `EVENT_RECORD.UserContext`, at the cost of one mutex lock per
    event) — **only one `EtwMonitor` should ever exist**. The callback wraps its body in
    `std::panic::catch_unwind` since a panic unwinding across the `extern "system"` boundary into
    `ProcessTrace`'s own call stack would be UB.
  - **Degrades gracefully:** `EtwMonitor::is_available() == false` (no privilege, provider absent,
    older Windows) leaves the rest of the app unmodified — `process_etw()` just drains an empty
    channel every frame.
  - **Correlation (`app.rs::process_etw`):** `models.rs` gained `tx_bytes`/`rx_bytes` on
    `ConnectionRecord` (both construction sites in `process_sniffer`). `FlowBytes` accumulate onto
    the matching `record_map` entry, or buffer in `etw_pending_bytes: HashMap<ConnectionKey,
    (u64,u64)>` (bounded — cleared wholesale past 2000 entries) for the real race where an ETW event
    arrives before the poller's next 500ms tick creates the record; `apply_pending_etw_bytes` drains
    the buffer at both record-creation sites. `DnsQuery` answers forward-populate `dns_cache`
    (overwrite — forward resolution is authoritative over the reverse-PTR guess in `dns.rs`) and feed
    `DnsExfilDetector::observe`. Surfaced via the previously-dead `utils/net.rs::format_bytes` in the
    IP inspect panel (`show_inspect_panel`) — summed `tx_bytes`/`rx_bytes` across every live record to
    that remote IP.
  - **`core/dns_exfil.rs`:** hand-rolled Shannon entropy (bits/char over a label's character
    distribution — no regex/crate) + a small curated eTLD+1 table (`MULTI_PART_TLDS`, e.g. `co.uk`,
    NOT the full Public Suffix List) + a safe-domain substring allowlist mirroring `honeypot.rs`'s
    `safe_asn` pattern (CDNs/cloud infra that legitimately generate high-volume, entropy-looking
    subdomain traffic). `DnsExfilDetector::observe` aggregates per-registrable-domain inside a
    rolling 10-minute window and only flags once **query volume AND unique-subdomain count AND
    max-label entropy AND max-label length** all cross their thresholds together (deliberately
    conservative — a single strong signal isn't enough) → `SignalKind::DnsExfil` (T1048.003, sev 80)
    via `emit_signal`.
  - **Known limitation:** the live `ProcessTrace` pump is integration-tested manually only (same
    caveat as every other FFI poller in this project — `sniffer.rs`, `lan.rs`). The `sport`/`dport`
    network-byte-order assumption is an informed inference (TDH's distinct `win:Port` outType implies
    it, matching `sniffer.rs::port_from_raw`'s existing convention for the same kind of field) rather
    than a live-traffic-confirmed fact — verify during the manual smoke test.

- **`core/process_policy.rs` — Zero-Trust per-app egress (#10).** Extended the existing policy engine
  with a per-policy `PolicyMode` (`Monitor` | `Enforce`). Monitor = today's behaviour (empty allowlist
  allows anything). **Enforce = deny-by-default**: empty allowlist blocks ALL egress; anything outside
  `allowed_cidrs`/`allowed_ports` returns a violation with forced `action="block"`. The ONLY logic
  delta vs Monitor is the both-empty case + forced action. `mode` field on `PolicyRaw` defaults to
  `"monitor"` (backward-compatible with existing `process_policies.json`). `enforce_count()` for the
  startup banner. Enforcement rides the existing `policy_action=="block"` path in `process_sniffer`,
  which was upgraded from `block_ip` to **`kick_and_block`** (RST the in-flight connection + firewall
  rule) — this affects Monitor-block rules too, which is desirable. Enforce blocks are labelled
  "ZERO-TRUST BLOCK". Scoped to external egress automatically: LAN/loopback classify Friend before
  reaching the policy stage. Caveat: detect-then-block (no WFP driver); interactive prompt is future.

- **`core/playbook.rs` — SOAR-lite response (#7).** `PlaybookEngine.evaluate(&sig, now)` matches
  signals by ATT&CK kind + `min_severity`, returns `PlannedAction`s (`FirewallBlock`/`KillProcess`/
  `Toast`) — pure decision logic; `app.rs::execute_playbook_actions` performs effects. **Safety is
  layered:** global `armed` kill-switch (toolbar **SOAR** toggle, persisted); per-playbook `dry_run`
  (default true → logs "WOULD…", executes nothing); the `KillProcess` playbook ships **disabled**;
  `app.rs::is_protected_process` refuses to kill system procs / unknown names / itself;
  per-playbook throttle; block/kill are elevation-gated and appended to `data/soar_audit.log`.
  `kill_process` is a new `OpenProcess`+`TerminateProcess` FFI (module fn, non-Windows stub). Hooked
  into `record_signal` so every signal is evaluated. Config `data/playbooks.json` (safe-default
  template written on first run).

- **`core/correlation.rs` — ATT&CK kill-chain correlation (#4).** `CorrelationEngine.ingest(&sig)`
  groups signals by **process name** within a 5-min sliding window into ranked `Incident`s, each an
  ordered ATT&CK technique chain. Score = Σ step severities + `MULTI_TECHNIQUE_BONUS` per *extra*
  distinct technique (multi-stage > repeats). Consecutive identical (kind, remote) steps coalesce
  (`count`); chain + incident counts bounded. Two feed funnels in app.rs: `record_signal` (bus +
  correlation, NO alert — for detectors that already alert) and `emit_signal` (both + alert). **All
  major detectors now emit signals** (honeypot/beacon, scan×2, lateral, rule, port-baseline,
  masquerade/spawn-chain, ASN-DROP, intel, policy, tripwire, UEBA) — wired in `process_sniffer`
  alongside their existing alerts. ASN-DROP is recorded *after* the `ti` borrow of `self.tracker`
  ends (borrow-checker). New `BottomTab::Incidents` renders ranked incidents (snapshots owned view
  data to release the correlation borrow before egui). v1 correlates by process name; full
  process-tree merge is a future enhancement.

- **`core/behavior.rs` — UEBA (#2).** `BehaviorAnalyzer` learns per-process `{destination ASNs,
  countries, 24-bucket hour histogram}` and scores each new *public* connection `0..=100`:
  new-ASN (40) + new-country (35) + off-hours (25), clamped, alerting at ≥50. Conservative by design
  (a lone new ASN in normal hours < 50 → browsers don't flood); self-throttles by adopting a flagged
  destination into the profile. Trained after 15 obs; persisted to `behavior_baselines.json`
  (save_if_dirty on the 30 s tick + flush in `shutdown_save`, mirroring port_baseline). Scoring is a
  pure `score_connection(profile, asn, country, hour)` for deterministic tests; `hour_of` uses
  `chrono::Local`. Wired in `process_sniffer` right after the port-baseline block (public dests only),
  emitting `SignalKind::BehaviorAnomaly` (T1071) via `emit_signal`. **Complements** port_baseline
  (which still owns port novelty) — deliberately not merged, to avoid touching a working feature.

- **`core/signal.rs` — the bus.** `SecuritySignal { ts, pid, process, remote, kind, severity, detail }`
  + `SignalKind` (17 variants, one per detector family) + a static `attack_technique()` MITRE map.
  `SignalLog` is a bounded ring (cap 1000). It is the foundation the roadmap's correlation +
  playbook engines consume. `app.rs::emit_signal(sig)` is the single funnel: it records the typed
  signal **and** calls `push_threat_alert` (human alert + F10 timeline marker). Alerts are tagged by
  kind (Foe / Honeypot / Policy / Warn).
- **`core/deception.rs` — honeyports.** `DeceptionEngine` binds a `TcpListener` per decoy port
  (default 23/445/1433/2222/3389/5900) on its own worker thread, non-blocking `accept()` poll
  (≤50 ms), accept→close→`mpsc` a `TripwireHit`. Per-source throttle (5 s) prevents scan floods.
  Config `data/deception_config.json` (`enabled`/`ports`/`auto_block`), **default disabled**;
  `set_enabled` (dis)arms + persists. `is_own_decoy(pid, local_port)` lets `process_sniffer` skip
  the sentinel's own listeners. `app.rs::process_deception()` drains hits each frame (runs even when
  minimized-to-tray), emits `Tripwire` signals (T1046, severity 90) + a toast, and — if `auto_block`
  and elevated — firewalls the source. Toolbar **DECOY** indicator toggles it at runtime.
- **Time base note:** ALL toasts are stamped with **unix** time at creation (every `push_toast`
  caller uses `SystemTime::now()`; `process_sniffer`/`process_deception` have no egui `ctx`).
  `show_toasts` therefore also computes a unix `now` for expiry/fade — **not** `ctx.input(|i| i.time)`
  (egui seconds-since-start), which mixed clocks and pinned every threat toast at full opacity forever.
  Fixed 2026-07-09; guarded by `app.rs` `mod tests` (toast lifetime + mixed-clock regression).

---

## Intelligence Batch 2 (2026-09-26) — identity, evidence, roads-out, FREEZE

Plan, status table and build notes: `rust/INTELLIGENCE_BATCH2_PLAN.md`. Next batch (built — see the
Batch 3 section below): `rust/INTELLIGENCE_BATCH3_PLAN.md`. All new modules are in
`src/core/` and are pure where possible; `app.rs` feeds them.

**Identity and evidence**
- **`identity.rs`**: `PathClass`, and an `IdentityLedger` of (name, publisher, folder class)
  identities, persisted in `data/identity_ledger.json`.
  - It is fed only *final* signature verdicts, from `drain_file_intel` → `observe_identity`.
  - A shift raises IMPOSTOR.
  - `trust_ok` gates FRIEND granted by the trusted-programs list: `FRIEND_PROCESS_PENDING` /
    `_MISMATCH` reasons, re-granted when the verdict lands.
- **`evidence.rs`**: `assess(EvidenceInput) -> Evidence` (hand-set weights, factors, confidence,
  ROUTINE).
  - `ConnectionRecord` gained `verdict_reason`, `habit` (captured before UEBA adopts the destination)
    and `evidence`.
  - Re-assessment happens only on change:
    - at creation;
    - when a file verdict lands;
    - on a signal naming the pid/program (`flag_for_evidence`; flagged for 30 min);
    - once a second for unsettled rows (`refresh_evidence`).
  - ROUTINE is an explanation layer: classification stays UNKNOWN.

**Detections**
- **`provenance.rs`**: MOTW (`:Zone.Identifier`) is read on the file-intel worker (`FileVerdict.motw`
  / `created`). `check_download` raises DOWNLOADED once per file.
- **`netpath.rs`**: an idle-zero watcher thread (registry / dir-change / NotifyAddrChange /
  NotifyRouteChange) sends `Snapshot`s. `NetPathJudge` learns hosts / proxy / WinHTTP / DNS per
  network, and gateway MAC per attachment (`on_neighbors`, fed from `LanMonitor::neighbors`).
  Findings raise ROADS-OUT.
- **`webservice.rs`** (WEB-SERVICE, from `process_etw` DNS events) and **`loopback.rs`**
  (BROWSER-DEBUG, from `check_loopback` on loopback rows).

**Action Center**
- **`containment.rs`**: `Freezer` (NtSuspendProcess/NtResumeProcess looked up at run time;
  `data/frozen.json`).
  - The jail is `FwOp::Jail` / `Unjail` → `FirewallManager::jail_program` (`ThoughtSlayer_jail_…_in/_out`).
  - `Action::Freeze` / `Thaw`, `UndoOp::Thaw`, auto-thaw in `tick_sparklines`, and a quit prompt
    (`show_quit_prompt`).
- **Action Center additions:**
  - `Case.triage` (`triage_for`), `recommend`, and the decision bar;
  - `impact_lines` (blast radius, gathered by `impact_input` + `window_titles`);
  - CONTESTED cases (`KeepTrusting` / `Unmark`);
  - `RestartAsAdmin`;
  - tuning rules (`tuning.rs`, `data/tuning.json`), which suppress in `emit_signal`, never in
    `record_signal`.

**GUI**
- **`firsts.rs`**: NEW TODAY (`data/new_today.json`).
- Dashboard hero: sensor chips (animated one-shot) + PARTIAL VIEW.
- Banner: RESTART AS ADMINISTRATOR (`relaunch_as_admin`, ShellExecuteW "runas").
- Table: attention sort (`attention_rank`), ROUTINE / UNEXPLAINED filters, and the evidence panel in
  the expanded row.
- MAP: packets follow ETW bytes/s (`map_flow_packets`); ROUTINE arcs dim and still.
- Store/MSIX trust: `ProcessResolver::check_signature` step 3 → `core::package::package_signer`
  (GetStagedPackagePathByFullName must equal the file's package folder; GetStagedPackageOrigin via
  kernelbase at run time; PackageIdFromFullName FULL for the publisher DN).
- Intent (C6): `core::intent::sample` runs in the sniffer poll loop; `judge(pid, name, first_seen)`
  fills `ConnectionRecord.intent` at creation; `EvidenceInput.intent/program`; ANOMALY and
  `raise_exfil` +10 for autonomous unsigned programs.
- SIDELOAD (D6): `SignalKind::SideloadEgress`; `core::sideload::SideloadWorker` requested by
  `maybe_scan_sideload` (sniffer public path + `drain_file_intel`), drained by `drain_sideload`.
- Network kind (C5): `core::infra::classify(asn)`; ORG cell `paint_org`; `EvidenceInput.infra`.
  Publisher affinity (C4): `infra::publisher_affinity` → `EvidenceInput.affinity` (+15).
- Case file (A4): `TableAction::CaseFile` / `Action::CaseFile` → `write_case_file` (app.rs) →
  `core::casefile::{to_html, to_json, prune_dir}` in `data/cases` (≤ 100 per extension).
  Preview hook `…:case`.
- EXPOSURE bottom tab (`show_exposure_tab`, `exposure_doors` cached per `records_gen`): sniffer
  `SnifferDiff.listeners` (TCP LISTEN set, sent on change) + UDP service endpoints;
  `core::exposure::{reach_of, port_info, udp_is_service}`.

**Pseudo-processes**
- PID 0/4 are excluded from the port baseline, UEBA and rule engines, and from identity.

## Intelligence Batch 3 (2026-09-26/27) — protect & help, Action Center / Map / Field Guide

Plan, status table (§0.4) and build notes (§9): `rust/INTELLIGENCE_BATCH3_PLAN.md`. Every alert went
through a live survey on this machine first (§0.3 "no noise"). `SignalKind::ALL` is now 38.

**Protections** (pure modules in `src/core/`, fed by `app.rs`)
- **`remote_control.rs`** (P1, REMOTE-CONTROL): remote-control tools by name/publisher, a
  stream judge on ETW bytes, gate vs `data/remote_sessions.json` → banner (END IT / I started it).
- **`secrets_watch.rs`** (P2, BROWSER-SECRETS) + `etw::FileMonitor` (Kernel-File, its own session):
  `app::raise_browser_secrets` turns a finding into an alert (toast at 75+, sound at 80+) and a signal
  (wired 2026-10-29 after an elevated survey; the provider needs Administrator). Since Batch 4 the judge
  also holds the real browser to the code that opened the store (`ThreadOrigin`, below).
- **`clipboard_guard.rs`** (P3, CLIPPER): validated wallet addresses (bech32/base58check),
  clipboard listener thread, swap banner with RESTORE.
- **`capture_watch.rs`** (P4, LISTENING): CapabilityAccessManager in-use mic/camera + upload meter;
  status-bar MIC/CAM chips.
- **`persistence.rs`** (P5, PERSIST+NET): Run keys / Startup folders / tasks baseline
  (`data/persistence.json`), `PersistWatch`, remove/restore startup entries (undoable).
- **`removable.rs`** (P6, USB-RUN), **`staging.rs`** (P7, STAGING, archives written then uploaded).
- P8 download story: `field_guide::{DownloadLine, download_sentence, describe_incident_from}`.
- **`probation.rs`** (P9): first 10 minutes of a new unsigned/downloaded program → one card, no
  alert (`data/probation.json`).

**Design**
- **`safety_check.rs`** (U1): IS MY COMPUTER OK? (button in the SYSTEM STATUS title row;
  `data/last_check.json`).
- Action Center (U2–U4): `ac::case_timeline`, `app.case_extras` ("If you do nothing…"), freeze
  countdown ring (`Freezer::shift_thaw`, `Action::ExtendFreeze`).
- Field Guide: "Seen on your machine" (`app.seen_here`, U8); glossary underline + hover
  (`field_guide::glossary_matches`, `ui::field_guide::glossary_text`, U9).
- Map (U5–U7): EXPOSURE layer (door notches on HOME, violet inbound arcs, `theme::COLOR_INBOUND`),
  24H trails (**`ui/ghost_trails.rs`**: rasteriser + view-anchored texture cache), program focus
  (`TableAction::ShowOnMap`, PROGRAM picker, SHOWING chip; `map_focus` not persisted).
- `GeoInfo.accuracy_km` (GeoIP accuracy radius, serde default) shown in the marker hover; CDN / anycast
  addresses say so (`infra::many_places`).
- EXPOSURE fixes: **`core/door_fix.rs`** (door families, `Target`, `Scope`, `RuleSpec`, rule names
  `ThoughtSlayer_close_…`, `closed()`, firewall state parsing, `in_remote_session`), `Action::CloseDoor` /
  `OpenDoor` + undo, `FwOp::CloseDoor` / `OpenDoor`. `ExposureDoor.decoy` marks DECEPTION tripwires.

**Idle cost (2026-09-27/28)** — "idle means zero work":
- `utils::wake` (workers wake the UI) + `HEARTBEAT` 1 s in `update`; no unconditional timers. Anything
  that animates requests frames only while it moves (title bar, map, graph, ghost-trail settle).
- `utils::rate::RateWindow` — steady 2 s byte-rate windows (ETW bursts).
- `utils::perf` — `TS_PERF=1` frame/causes log + `perf::span` slow sections (≥ 8 ms). Measure first.
- GeoIP DBs read in place / memory-mapped; the basemap's full level loads on demand (`WorldMap::trim`).
- `utils::fsx::write_atomic_later` — background crash-safe writes (big / frequent saves); `flush_writes` on exit.
- `utils::frame_cap` — frames ≥ one display refresh apart, ≤ 144 Hz.

**Round 3 (2026-09-28):** `core/door_usage.rs` (learns who uses each door → advice), `core/feature_switch.rs`
(turn a door's feature off with exact undo; `FeatureWorker`), `core/geo_update.rs` (opt-in DB-IP Lite update,
checked before use), `geo::GeoLocator::reload` / `city_info` (newest database wins; credits shown).

## Detection Batch 1 follow-ups, svchost identity and Intelligence Batch 4 (2026-10-29 → 2026-10-31)

Records (what was built, verified and not seen): `INTELLIGENCE_BATCH3_PLAN.md` §9 (up to 10-29),
`SERVICE_ID_MAP_PLAN.md` (Status) and `INTELLIGENCE_BATCH4_PLAN.md` (Status, incl. "Second audit
(2026-10-31)"). The module list is in the Repository Layout above; what each adds:
- **Evidence facts** (`evidence.rs` `assess`): `beacon.rs` (check-in on a clock), `shape.rs` (server spoke
  first on 443/80), `prevalence.rs` (network new to the PC −10, common 0; a publisher's learned networks:
  usual 0, new to a mature publisher on rented hosting or a VPN −10), `service_identity.rs` (−35 / −30 / −50
  for an unsigned or user-writable ServiceDll inside svchost). ROUTINE needs every fact ≥ 0, no clock
  check-in, no rented server and no script host. A signature is never a pass.
- **`ghost.rs`**: GHOST-THREAD from Winsock-AFD events 1018/1021. `thread_start(pid, tid, at)` gives a
  thread's start module, a LoadLibrary export, a ghost `Region`, or `Hidden` (the start memory was freed or
  made non-executable; `start_mem`, `HIDDEN_WHY`, severity 85).
- **BROWSER-SECRETS, P-3** (`etw.rs` file events carry the issuing thread for secret-store opens only;
  `secrets_watch::ThreadOrigin::concern`): injected code 90/70, LoadLibrary start 85, a module outside the
  browser's folder and Windows 85 or 70, a System-class module needs a verified signature, a thread gone
  when checked 60. A burst keeps its worst thread. Needs Administrator. `PathClass::WindowsWritable`
  (`identity.rs`) is a Windows folder anyone can write to: user-writable, never "System".
- **`dns_provenance.rs`**: Windows' DNS cache is read once at start (`ipconfig /displaydns`); programs
  already running when watching began are judged (never-resolves bar 5), and their pre-watch addresses are
  excused only for signed, non-script programs whose address the cache held at start.
- **`persistence.rs`**: `parse_command` reads certutil, bitsadmin, msiexec, curl/wget, wmic and wrapper
  programs (`Target.fetch` = the URL host, `Target.runner` = the program a wrapper starts); the baseline
  records `BASELINE_FORMAT` so entries newly readable are learned once.
- **`process_resolver.rs`**: the parent snapshot is `NtQuerySystemInformation` with creation times;
  `check_live` re-reads a new connection's pid when its live creation time differs; `walk_parents` stops at
  a parent created after its child (a reused pid). Also `command_line`, `version_info`,
  `redact_command_line` (case files are redacted).
- **`process_policy.rs`**: a child is held to every policied ancestor up to `INHERIT_DEPTH` (6), the
  strictest wins; `"children": "free"` frees programs it starts; `passes_to_children` is false for Windows
  and shell processes. App side: `app::inherited_policy`, a violation cuts the connection (no rule).
- **`playbook.rs`**: `ActionKind::ContainTree` (playbook `contain-multi-stage`, shipped off and dry-run;
  `CONTAIN_SECS` 3600). `app::contain_tree` holds a multi-stage incident's own processes to what they used
  before it, cuts the rest, makes no firewall rule, lifts itself, Undo = `UndoOp::LiftContainment`. A
  `playbooks.json` that couldn't be read is never overwritten (`save_blocked`).
- **`connection_log.rs`** entries also record `process_path` and `cls_then` (verdict at the time) for
  **`replay.rs`**; the G7 strip and band are `app::show_replay_strip` / `replay_rows_for` (MONITOR only).
- **Ctrl K typed commands (G6)**: `app::palette_commands` (verbs block, inspect, freeze, map, case, trust,
  log, kick; `palette_verb_items` applies the same checks as the MONITOR menus).
- **`away.rs`**: AWAY, fed by `intent::idle_secs` once a frame.

## Elevation (Administrator) requirement

`build.rs` embeds a `requireAdministrator` application manifest, so Windows shows the UAC
prompt at launch and refuses to run unelevated (matching the old Python `uac_admin=True`).
Firewall block, TCP kick, and full process path/signature resolution of system PIDs all need
admin rights. As defense-in-depth, `app.rs::process_is_elevated()` (`shell32::IsUserAnAdmin`)
sets `is_elevated` at startup; when false, an amber `elevation_warning` banner is shown and a
Warn alert is pushed. (Note: `requireAdministrator` also means `cargo run` from a non-elevated
shell will fail to launch — run the built exe from an elevated context, or launch the exe
directly and accept the UAC prompt.)

---

## AlertPanel (ui/alerts.rs)

- Stores up to 500 `AlertEntry` items (timestamp, message, `AlertTag`)
- Tags: Friend, Foe, Info, Warn, Honeypot, Policy
- `show()` returns `Vec<AlertAction>` — caller applies them after rendering
- `AlertAction` variants: ClearAll, ClearEntry(usize), CopyMessage, CopyIp, MarkFriend,
  MarkFoe, FilterProcess
- Right-click context menu on every row (extract IP/exe from message text)
- Auto-scroll toggle per session

---

## ConnectionTable (ui/connection_table.rs)

- Columns: Status, Process, RemoteAddr, RemotePort, LocalAddr, LocalPort, State, Geo,
  Org, Duration, PID, Spark
- Sort: click column header; toggle asc/desc
- Filter: FilterMode enum (All / FriendsOnly / FoesOnly / UnknownOnly / IntelHits / PolicyViolations
  / Routine / Unexplained)
- Search: substring match across process, IP, state, geo, and the Windows service a PID hosts
- Grouping (2026-09-26, default ON, persisted as `SessionMeta.monitor_grouping` / `monitor_folds`):
  `build_items` turns the display order into `Item::Group` headers + `Item::Row(i, tree)` rows.
  Group key = `program_stem` (lower-case, no .exe), folded into a family by `fold_families`
  (whole-prefix ≥ 4 chars AND a shared `install_root`), or `UNIDENTIFIED_KEY` / `SERVICES_KEY` for
  placeholder names. `Group::summarize` computes the header aggregate. Auto-fold = worst
  `attention_rank` ≥ 2; `group_state` holds the user's own choices (bounded 256). Singleton groups
  render as plain rows.
- Services: `table.services: HashMap<pid, SvcInfo>` set by the app from `core::services::ServiceWatcher`
  (`drain_services` / `sync_table_services`; pruned to live PIDs incl. listeners in `tick_sparklines`).
- Icons: `table.icons: ui::icons::ProgramIcons` (worker thread, keyed by (path, px), bounded 384).
- Inline expand: Space/Enter or double-click opens a detail panel (adds SERVICE line)
- Keyboard: j/k/↓/↑ over rows + headers (`DataGrid::scroll_to` follows), ←/h fold, →/l unfold/step in,
  f/g/x mark foe/friend/kick (rows only) — covered by a headless egui test
- Sparkline column: last 5 activity buckets, painted bars (header = family sum)
- Actions emitted as `Vec<TableAction>` via `take_actions()` each frame (`ZtLearn` added)
- Preview hooks: `monitor:<tab>:unfold`, `monitor:<tab>:menu`, `monitor:exposure`

---

## Toast System

- Per-toast `ToastEntry { id: u64, message, color, born_at, expires_at, ip, proc_name }`
- `toast_next_id` increments monotonically — each toast Area gets a unique ID
- Displayed in `Order::Tooltip` Areas; position: top-right, stacked vertically
- X button dismisses; right-click context menu: Dismiss, Dismiss all, Copy IP, Copy IP
  to search, Filter by process
- Auto-expire after 5 seconds (alpha fade-out begins at 3.5 s)

---

## CRT Visual Effects (ui/crt.rs)

- **BootAnimation:** typewriter-style text intro, then fade-out
- **PhosphorTitleBar:** custom title bar with glow title, signal bars, min/max/close
  buttons, mascot icon, drag-to-move
- **SignalMeter:** scrolling bar chart in status bar
- **paint_scanlines:** full-screen horizontal line overlay (Order::Foreground)
- **paint_hazard_border:** yellow/black hazard tape frame

---

## Build and Run

```powershell
cd rust
cargo build           # debug build
cargo build --release # release build (strip + LTO)
cargo run             # run debug build  
```

The app **requires Administrator rights** (firewall writes, TCP kick, full process
resolution). A `requireAdministrator` manifest is embedded via `build.rs`, so the built exe
auto-prompts for UAC. Consequence: `cargo run` from a non-elevated shell fails to launch —
run the exe from an elevated context, or launch `target/<profile>/thoughtslayer.exe` directly
and accept the prompt. `cargo build` / `cargo check` are unaffected.

GeoIP requires `data/GeoLite2-City.mmdb` — download free from MaxMind.
Blocklists are downloaded on-demand via "UPDATE LISTS" button.

---

## Testing

```powershell
cd rust
cargo test --lib  # the library unit tests (528 pass + 11 ignored on 2026-10-31), unelevated
cargo check --all-targets   # must stay at zero code warnings (the 2 GeoLite2 build notes are expected)
```

- **Looking at the UI / measuring it:** `tools/preview/` (README.md) — the unelevated preview harness
  (`examples/visual_preview.rs`), screenshots, per-view CPU/memory with `TS_PERF=1` frame, repaint-cause,
  slow-section and heap logs. `TS_PREVIEW_X` / `TS_PREVIEW_Y` place the preview window (default 40, 40).
- **Location audit:** `TS_GEO_DIR=<data dir> cargo test --lib geo_audit -- --ignored --nocapture`.

- **Why lib + bin:** the bin embeds a `requireAdministrator` manifest, which would make its
  test harness fail to launch with "requires elevation" (os error 740). So all logic lives in
  the **library crate** (`src/lib.rs`); `main.rs` is a thin bin that `use`s `thoughtslayer::app`.
  The manifest is applied to **bin targets only** via `cargo:rustc-link-arg-bins=/MANIFESTUAC:...`
  in `build.rs`, and the bin's own unit-test target is disabled (`test = false` in Cargo.toml),
  so `cargo test` never touches the manifested binary.
- **Coverage:** `utils::net` (IP/CIDR/normalize/format), `core::tracker` (classification pipeline,
  masquerade/spawn-chain), `core::honeypot` (beaconing CV, port diversity), `core::threat_intel`
  (ASN parsing), `core::port_baseline` (learn→deviate), `ui::graph` (physics NaN-safety, pinning),
  `core::signal` (ATT&CK map + ring-buffer eviction), `core::deception` (throttle, self-exclusion,
  live socket tripwire), `core::behavior` (UEBA weighting, learn→adopt, ASN parse, persistence),
  `core::correlation` (windowing, multi-technique scoring, coalescing, ranking, dedup),
  `core::playbook` (trigger match, severity/kind gating, throttle, disarm, safe-default template),
  `core::process_policy` (monitor allow-any, enforce deny-by-default, mode default/parse, enforce_count),
  `utils::hash` (SHA-256 BCrypt known-answer vectors + file round-trip),
  `core::ioc` (hash/domain/ASN/JA3 parse, subdomain match, STIX tokenise, IP-vs-domain validator),
  `app` (`mod tests`: toast lifetime + unix/egui mixed-clock regression).
- Tests needing a data dir use `std::env::temp_dir()`. `HoneypotDetector::feed` treats a
  `timestamp <= 0.0` as "unknown → use wall clock" — tests must pass positive timestamps.

---

## Known Constraints and Edge Cases

1. **egui_extras not available** — never use `TableBuilder` or `TableRow`.
2. **No regex crate** — all string parsing is manual char-by-char or `find`/`rfind`.
3. **ui.put() uses position-based ID** — avoid using `ui.put()` for widgets at positions
   that could coincide across frames or tabs.
4. **Windows-only** — `tray_icon`, `FirewallManager`, and the sniffer all use Windows API.
   `#[cfg(target_os = "windows")]` guards the tray fields.
5. **Sniffer is poll-based** — no raw packet capture; it polls `GetExtendedTcpTable` / `GetExtendedUdpTable`.
6. **process_resolver cache TTL** — cached entries expire after 60s; empty paths force refresh.
7. **ProcessResolver::resolve** returns early if `now - cached.cached_at < CACHE_TTL && !cached.path.is_empty()`.
8. **MUST_BE_SIGNED list** — do NOT add browsers (chrome, firefox, etc.) — they load
   unsigned helper processes legitimately.
9. **f32 precision in map projection** — at zoom > 15x, lat/lon precision degrades slightly;
   this is acceptable for a visual display.
10. **State persistence** — `data/thoughtslayer_state.json` is saved every 30s and on exit.
11. **Requires Administrator** — a `requireAdministrator` manifest is embedded, so `cargo run`
    from a non-elevated shell will fail to launch. Run the built exe elevated (or accept the
    UAC prompt). `cargo build` / `cargo check` are unaffected.

---

## Session History (completed features)

All features below are implemented and building:

| Feature | Status |
|---|---|
| Corner/edge resize (no title bar) | ✅ |
| ProcessResolver LRU cache + TTL fix | ✅ |
| tracker.rs: browsers removed from MUST_BE_SIGNED | ✅ |
| AlertPanel: AlertAction enum + context menus | ✅ |
| Toast overlay: X dismiss + right-click menu | ✅ |
| Map tab: equirectangular, zoom/pan, continent polylines | ✅ |
| Timeline tab: per-process timeline bars | ✅ |
| Tab keyboard cycling (Tab key) | ✅ |
| CLEAR button (Alerts + Log tabs only) with confirm dialog | ✅ |
| / key to focus search box | ✅ |
| Inspect panel (floating IP detail window) | ✅ |
| Blocklist background downloader | ✅ |
| Lateral movement detector | ✅ |
| Rule engine (behavioural alerts) | ✅ |
| Widget ID collisions fixed (push_id in table rows + alert rows) | ✅ |
| Map: enriched MapNode from live records (IP, process, PID, org, direction) | ✅ |
| Map: directional bezier arcs (gradient brightness, animated packet particle, arrowhead) | ✅ |
| Map: node hover tooltips (IP/process/PID/port/direction/org) | ✅ |
| Map: node right-click context menus (mark friend/foe/unknown, block, copy IP, open inspect) | ✅ |
| Map: smoother proportional zoom (0.15%/pixel vs binary 1.06x steps) | ✅ |
| Map: stats bar now shows direction counts (↗OUT / ↙IN) | ✅ |
| Map: RESET MAP button uses named push_id to prevent position-based ID collision | ✅ |
| Map: process:port label shown at zoom ≥ 3x | ✅ |
| Title bar height increased 52 → 70px (larger mascot icon) | ✅ |
| Windows console suppressed via cfg_attr(windows_subsystem = "windows") | ✅ |
| Admin elevation: requireAdministrator manifest + IsUserAnAdmin banner | ✅ |
| Graph tab: force-directed HOME→process→IP topology (drag/zoom/pan, hover, context menu) | ✅ |
| Graph tab: optional country-tier clustering (GEO toggle) | ✅ |
| AlertTag::Policy wired — policy-rule foes tagged distinctly from blocklist foes | ✅ |
| HOME location: multi-dir search + OS-timezone dynamic fallback + startup alert | ✅ |
| Map: enforce equirectangular 2:1 aspect (base_w = min(w, h·2)) — no horizontal stretch | ✅ |
| UDP endpoint monitoring (GetExtendedUdpTable v4+v6) — protocol=UDP rows + status count | ✅ |
| lib+bin split — logic in library crate so `cargo test` runs unelevated (36 tests) | ✅ |
| ASN-DROP: Spamhaus asndrop.json by AS number → Foe (threat_intel.asn_drop_hit) | ✅ |
| Learned per-process port baseline (port_baseline.rs) — deviation alerts, persisted | ✅ |
| Tray/close termination fix — perform_quit + process::exit (event loop wouldn't exit w/ tray) | ✅ |
| v2 #0: Security-signal bus (signal.rs) — SecuritySignal/SignalKind + ATT&CK map + SignalLog | ✅ |
| v2 #3: Active deception honeyports (deception.rs) — opt-in tripwires, DECOY toggle, auto-block | ✅ |
| v2 #2: UEBA anomaly scoring (behavior.rs) — new-ASN/country/off-hours 0-100 score, persisted | ✅ |
| Toast time-base fix — show_toasts uses unix (was egui time) so threat toasts fade/expire | ✅ |
| v2 #4: ATT&CK kill-chain correlation (correlation.rs) — signals → ranked incidents, INCIDENTS tab | ✅ |
| v2 #7: SOAR-lite response playbooks (playbook.rs) — dry-run default, kill-switch, protected-proc guard | ✅ |
| v2 #10: Zero-Trust per-app egress (process_policy.rs) — Enforce deny-by-default + kick_and_block | ✅ |
| v2 #8: Offline IOC / binary-hash (ioc.rs + utils/hash.rs) — BCrypt SHA-256, STIX/MISP feeds → IocHashHit | ✅ |
| Console-window fix — utils/proc.rs quiet_command (CREATE_NO_WINDOW) for all netsh/powershell spawns | ✅ |
| Bottom-panel divider fix — self-managed height (bottom_panel_h + exact_height + custom drag grip) | ✅ |
| DASHBOARD hub → promoted to top-level MainView (full-window, toolbar DASHBOARD\|MONITOR tabs) | ✅ |
| Dashboard redesign — responsive tile grid, hero numbers, top-talkers + recent-signals tiles | ✅ |
| Graph Phase 1 (GRAPH_UPGRADE_PLAN.md) — phosphor bloom + heat decay + weighted edges + flow dots/arrowheads + click-to-focus (5 tested helpers) | ✅ |
| Dashboard overhaul — fixed horizontal_wrapped drop-off bug (deterministic dash_card rows); status-verdict hero + live rate sparkline + traffic-composition/top-origins row | ✅ |
| Graph Phase 2 (GRAPH_UPGRADE_PLAN.md items 6–11) — HEAT color toggle + threat-ring pulse + spawn-in + convex-hull cluster islands + median-clamp/FIT VIEW + culling/lite-mode (6 tested helpers) | ✅ |
| Dashboard responsive flow-wrap grid (dash_flow_row/dash_flow_cols) — tile rows wrap to extra rows below a per-row min width instead of squeezing or overflowing; always-visible scrollbar | ✅ |
| v2 #9: LAN asset inventory + rogue-device detection (core/lan.rs) — GetIpNetTable2 neighbor poll, embedded OUI table, NewLanDevice signal, DEVICES tab | ✅ |
| v2 #1+#5: ETW kernel network telemetry + DNS-exfil detection (core/etw.rs + core/dns_exfil.rs) — raw FFI Kernel-Network/DNS-Client real-time session, per-flow bandwidth, Shannon-entropy DNS tunneling detector | ✅ |
| Action Center v1 (2026-09-25) — ACTIONS view (F2): NEEDS YOU cases (FOE connections / incidents / detection alerts / reduced protection), typed actions with Safe/Undoable/Confirm risk, TOOLS, HISTORY with undo (data/action_history.json); ELEVATED RISK counts only detection-path alerts (AlertPanel::push_threat/threat_count); Field Guide gained Common programs + incident stories; toolbar table controls only in MONITOR, status items give way when narrow | ✅ |
| Field Guide (2026-09-25) — GUIDE top-level view (F1, ← BACK), core/field_guide.rs content + exhaustive SignalKind coverage, Explain on alerts / incident steps / table rows / map markers, dashboard + header hover text from the guide, printable HTML export; typed `Act` = Action Center hooks. Also: map right-click lists every connection behind a marker; preview harness uses its own ETW session | ✅ |
| Detection Batch 1 (DETECTION_BATCH1_PLAN.md, 2026-09-25) — DIRECT-IP (dns_provenance.rs; DNS-Client 3018 cache events now consumed alongside 3020), BINARY-SWAP (signer_ledger.rs; cached signatures re-verified when a file's size/mtime changes), DGA (dns_exfil.rs `looks_generated`), CANARY (canary.rs + deception config), EXFIL (exfil.rs; `BehaviorAnalyzer::novelty`); sniffer marks inbound (accepted) connections; `ProcessResolver::start_time` | ✅ |

## Batch 5: weak spots and paste-trap (2026-12-14)

Record: `INTELLIGENCE_BATCH5_PLAN.md` (Status).
- **`wfp.rs`**: our own provider and sublayer; a filter is named like the netsh rule it replaces, so
  `parse_rule_name`, the viewer and undo are unchanged. `FwOrigin::life()` decides: tripwire, SOAR and
  policy blocks are `Life::Session` (gone when the process ends); everything you ask for is persistent.
  Door (port) rules are still netsh. These filters don't show in Windows Defender Firewall's window.
- **`ConnectionKey.owner`**: the pid for UDP, 0 for TCP. Build it with `ConnectionKey::owner_for`.
- **`PathClass::replaceable()`** = `user_writable()` or a per-user install: use it in tamper checks only;
  "is it installed?" keeps `user_writable()`.
- **`clipboard_guard::paste_trap`**: judged on the listener thread when a browser writes the clipboard;
  only a `PasteTrap` (no text) leaves it. Test samples stay short and inert (`.invalid` hosts): realistic
  attack lines on a command line are flagged by Windows Defender.
