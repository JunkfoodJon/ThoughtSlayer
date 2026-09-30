# ThoughtSlayer — Implementation Roadmap (v2 feature program)

**Status:** planning. Authored 2026-07-09. Companion to `AGENT_CONTEXT.md` (architecture) and
`portfolio.md` (rationale). This document is the *grounded* build plan for ten enterprise-grade
capabilities, sequenced by dependency. Every integration point below is anchored to real code
(`file:line`) as it exists today, so a future session can start implementing without re-discovery.

> **How to use this doc.** Work top-down by phase. Each feature has: what it delivers, the exact
> modules/structs to add or change, the hook points, the data-model/persistence deltas, the
> algorithm, **edge cases & failure modes** (non-negotiable per `instructions.md` — no happy-path-only
> work), an effort/risk rating, and the tests to add. Check items off as they land. Keep `cargo test`
> green and the build zero-warning at every step.

## Progress log

- **2026-07-09 — SHIPPED: Security-Signal bus (§2) + #3 Active Deception (honeyports).** First v2
  increment. `core/signal.rs` (`SecuritySignal`/`SignalKind`/`SignalLog` + ATT&CK map) and
  `core/deception.rs` (`DeceptionEngine` — opt-in honeyports, per-source throttle, self-exclusion),
  wired into `app.rs` (`emit_signal`/`process_deception`/`toggle_deception`, toolbar **DECOY**
  toggle). 36 tests pass (was 27), zero code warnings, release build + manifest intact. The signal
  bus's first producer is the tripwire; it's ready for #4 (correlation) and #7 (playbooks) to consume.
  Honeytokens (file canaries via `ReadDirectoryChangesW`) remain the deferred #3 v1.5 stretch.
- **2026-07-09 — SHIPPED: #2 UEBA anomaly scoring.** `core/behavior.rs` (`BehaviorAnalyzer`) —
  per-process destination (ASN/country) + timing (24-bucket hour histogram) baseline, composite
  0-100 score (new-ASN 40 / new-country 35 / off-hours 25, alert ≥50), self-throttling by adoption,
  persisted to `behavior_baselines.json`. Emits `SignalKind::BehaviorAnomaly` (added to the bus) via
  `emit_signal`. Wired in `process_sniffer` after the port-baseline block (public dests only). **Chose
  complement-over-absorb**: port_baseline still owns port novelty and was left untouched (honours the
  "don't gut working features" rule); a future consolidation could merge them with permission.
  44 tests pass (was 36), zero warnings, release build clean.
- **2026-07-09 — SHIPPED: #4 ATT&CK kill-chain correlation.** `core/correlation.rs`
  (`CorrelationEngine`) groups signals by process within a 5-min window into ranked `Incident`s with
  ordered ATT&CK technique chains; score = Σ severities + bonus per extra distinct technique
  (multi-stage > repeats), with coalescing + bounds. Added `record_signal` (bus + correlation, no
  alert) and wired **all major detectors** into the bus (honeypot/beacon, scan×2, lateral, rule,
  port-baseline, masquerade/spawn-chain, ASN-DROP, intel, policy) alongside their existing alerts —
  the bus now has ~11 producers. New **INCIDENTS** tab (ranked, expandable chains, red ⚠ badge when
  multi-stage). 53 tests pass (was 46; +7 correlation), zero warnings, release clean. *v1 correlates
  by process name; process-tree merge is the next correlation enhancement.*
- **2026-07-09 — SHIPPED: #7 SOAR-lite response playbooks.** `core/playbook.rs` (`PlaybookEngine`)
  matches signals by kind+severity → `PlannedAction`s (FirewallBlock/KillProcess/Toast), hooked into
  `record_signal`. **Safety-first**: global kill-switch (toolbar SOAR toggle), per-playbook dry-run
  default (logs "WOULD…"), kill playbook disabled by default, `is_protected_process` allowlist,
  per-playbook throttle, elevation-gated + `soar_audit.log`. New `kill_process` FFI. Config
  `data/playbooks.json` (safe defaults). 61 tests pass (was 53; +8), zero warnings, release clean.
- **2026-07-09 — SHIPPED: #10 Zero-Trust per-app egress. Phase 2 COMPLETE.** Extended
  `core/process_policy.rs` with `PolicyMode::{Monitor, Enforce}`. Enforce = deny-by-default (empty
  allowlist blocks all external egress; anything outside `allowed_cidrs`/`allowed_ports` → forced
  `block`). `mode` field defaults to `"monitor"` (backward-compatible). Upgraded the auto-block path
  to **`kick_and_block`** (RST in-flight + firewall rule). Scoped to external egress automatically
  (LAN classifies Friend earlier). 67 tests pass (was 61; +6), zero warnings, release clean.
  Detect-then-block (no WFP driver); interactive allow/block prompt is a noted future enhancement.
- **2026-07-09 — SHIPPED: #8 offline IOC / binary-hash reputation.** `utils/hash.rs` — SHA-256 via
  Windows **BCrypt FFI** (zero crypto crate, size-capped, known-answer tested). `core/ioc.rs`
  (`IocStore`) — universal-tokeniser ingest of `data/iocs/*` (STIX 2.x / MISP CSV / plain lists) into
  hash/domain/ASN/JA3 sets with strict domain validation + subdomain matching. Wired in
  `process_sniffer` after ASN-DROP: process-binary hash (cached by path) → resolved domain → ASN,
  first hit → Foe + `IocHashHit` (T1588). 77 tests pass (was 67; +10), zero warnings, release clean.
- **2026-07-10 — SHIPPED: #9 LAN asset inventory + rogue-device detection.** New `core/lan.rs`
  (`LanMonitor`) — passive `GetIpNetTable2` FFI (iphlpapi.dll) neighbor-table poll every ~45s (IPv4 +
  IPv6 in one `AF_UNSPEC` call), struct layout verified against the installed Windows 10.0.26100.0 SDK
  `netioapi.h` rather than reconstructed from memory (`MIB_IPNET_ROW2` = 88 bytes on x64, asserted by
  a unit test so ABI drift fails loudly). Curated embedded OUI table (`data/oui_prefixes.tsv`,
  intentionally small — virtualization NICs + Raspberry Pi only, since a wrong vendor guess is worse
  than "unknown"). Locally-administered-bit detection flags randomized MACs distinctly instead of
  treating them as new devices every rotation. Persisted roster `data/lan_devices.json` (MAC →
  first/last-seen/vendor/label/trusted). First-seen MAC → `SignalKind::NewLanDevice` (already defined
  in signal.rs) + alert. New **DEVICES** bottom tab (grid: MAC/IP/vendor/first-seen/last-seen/trust
  toggle). **Known limitation (by design, matches the plan's own caveat):** passive discovery only —
  no active ping sweep — and no `GetAdaptersAddresses` self-NIC exclusion (the neighbor table is
  other-hosts-only in practice, so this rarely false-positives; noted as a v1.5 gap, not silently
  ignored). 94 tests pass (was 88; +6), zero code warnings, release build clean.
- **2026-07-11 — SHIPPED: #1 ETW kernel network telemetry + #5 DNS tunneling/exfiltration detection
  (raw FFI, by explicit user decision — no `ferrisetw`, despite the roadmap's own prototype-first
  recommendation).** New `core/etw.rs` (`EtwMonitor`) — real-time ETW session over
  **Microsoft-Windows-Kernel-Network** (per-flow TCP/UDP v4+v6 send/recv byte deltas +
  connect/disconnect) and **Microsoft-Windows-DNS-Client** (forward query + answers via event 3020,
  preferring its v1+ `ClientPID` field over the header PID, which is usually the shared
  `svchost.exe` DNS-Client service, not the real caller). **Every FFI struct was verified against the
  installed Windows 10.0.26100.0 SDK headers with a compiled C probe** (`cl.exe` + `offsetof`/
  `sizeof`), not hand arithmetic — first-instinct field order for `EVENT_TRACE_LOGFILEW`/
  `MIB_IPNET_ROW2`-style structs has bitten this project before. Field *names* for the two events
  consumed (PID/size/daddr/saddr/dport/sport; QueryName/QueryResults/ClientPID) were read live off
  this machine's registered provider manifests (`wevtutil gp <provider>` /
  `System.Diagnostics.Eventing.Reader.ProviderMetadata`), not recalled from memory. Session
  lifecycle: `StartTraceW` → orphan-session recovery (`ControlTraceW(STOP)` + retry on
  `ERROR_ALREADY_EXISTS`) → `EnableTraceEx2` per provider (best-effort — one failing doesn't sink the
  session) → `OpenTraceW`/`ProcessTrace` on a dedicated worker thread (mirrors `Sniffer`'s shape) →
  named-property decode via `TdhGetPropertySize`/`TdhGetProperty` (no `TdhGetEventInformation`/
  `TRACE_EVENT_INFO` walk needed since the field names are already known). Degrades gracefully
  (`is_available() == false`) with no privilege / absent provider / older Windows — rest of the app
  runs unmodified. `models.rs` gained `tx_bytes`/`rx_bytes` on `ConnectionRecord`, correlated in
  `app.rs::process_etw` (bounded pending-bytes buffer for the record-not-created-yet race) and
  surfaced in the IP inspect panel via `format_bytes` (previously dead code, now has a real caller).
  New `core/dns_exfil.rs` (`DnsExfilDetector`, #5) — hand-rolled Shannon entropy + a small curated
  eTLD+1 table (not the full Public Suffix List) + a safe-domain allowlist (mirrors `honeypot.rs`'s
  `safe_asn` pattern) — flags a registrable domain only once query volume + unique-subdomain count +
  max-label entropy + max-label length all cross thresholds together inside a rolling 10-min window
  → `SignalKind::DnsExfil`. 105 tests pass (was 94; +11: 4 etw FFI/dispatch + 7 dns_exfil
  entropy/eTLD1/aggregation), zero code warnings, release build clean. **Known limitation:** the live
  `ProcessTrace` pump itself is integration-tested manually only (same caveat as every other FFI
  poller in this project) — port byte-order for `sport`/`dport` in particular is an informed
  inference (TDH's distinct `win:Port` outType implies network-byte-order storage, matching
  `sniffer.rs`'s own `port_from_raw` convention) rather than a live-traffic-confirmed fact; verify
  during the manual smoke test.
- Next up: **Phase 4 JA3/JA4** (#6, optional, needs a packet-capture driver — npcap/WinDivert,
  breaks the single-exe model) is the only remaining v2-roadmap item.

---

## 0. Hard constraints (do not violate)

These are load-bearing project rules; every plan below respects them:

- **No `tokio` / no async.** Concurrency is `std::thread` + `std::sync::mpsc` only. (ETW's blocking
  `ProcessTrace` pump maps onto this perfectly — see #1.)
- **No `regex` crate.** All parsing is `find`/`rfind`/char iteration (entropy, subdomain, STIX pattern
  extraction all done by hand).
- **No `egui_extras`.** egui/eframe 0.28. Every `ScrollArea` needs an explicit `.id_source()`.
- **Windows-only FFI**, `#[repr(C)]` structs, `extern "system"`. Non-Windows gets a stub (mirror
  `sniffer.rs:526` `#[cfg(not(windows))]`).
- **Offline / air-gapped.** No feature may phone home. Threat feeds are user-supplied files; ETW,
  ARP, and hashing are all local. (Blocklist *download* is the one opt-in network action and already
  runs via a `powershell` child process — `app.rs:4461`.)
- **Minimal dependencies.** Current deps: `eframe, serde, serde_json, maxminddb, ipnet, log,
  env_logger, rand, chrono, image, tray-icon` (`Cargo.toml:19-30`). New crates require justification;
  prefer FFI or hand-rolled to match the house style (e.g. the raw `WinVerifyTrust`/`CryptQueryObject`
  FFI in `process_resolver.rs:303-464`).
- **Admin already guaranteed.** `build.rs` embeds a `requireAdministrator` manifest — ETW sessions,
  `SetTcpEntry`, `TerminateProcess`, and the neighbor table are all available.
- **lib+bin split** — all logic lives in the library crate so `cargo test` runs unelevated. New
  modules go under `src/core/` or `src/ui/` and are declared in `lib.rs` module tree.

---

## 1. Dependency graph & phasing

Several items enable or share machinery with others, so this is **not** a flat list of ten. Build
order:

| Phase | Features | Why grouped | Needs a capture layer? |
|------:|----------|-------------|:---:|
| **0** | #3 Honeyports · #9 LAN asset/rogue-device · #8 IOC + binary hash | Self-contained, high-signal, no shared refactor. Ship value fast. | No |
| **1** | #2 UEBA · #4 ATT&CK correlation | Analytics over existing data. **Introduces the shared Security-Signal bus** that #4 & #7 both consume. | No |
| **2** | #7 SOAR-lite · #10 Zero-Trust egress | Both are *enforcement*; share firewall/kill primitives + the signal bus. | No |
| **3** | #1 ETW telemetry → #5 DNS-tunneling + bandwidth | ETW is the platform; #5 rides its DNS events; byte volume feeds back into #2. | **Yes — ETW** |
| **4** | #6 JA3/JA4 TLS fingerprinting | Needs raw handshake bytes → an npcap/WinDivert **kernel driver**. Breaks the single-exe model. | **Yes — packet driver** |

```
                        ┌─────────────── Phase 0 (independent) ───────────────┐
                        │  #3 Honeyports    #9 LAN/NAC    #8 IOC+hash          │
                        └──────────────────────────────────────────┬─────────┘
                                                                    │ (#8 feeds IOC store used by #6)
   ┌──── Phase 1 ─────┐                                             │
   │  #2 UEBA          │─── byte-volume feature ◄──────────┐        │
   │  #4 Correlation   │──┐                                │        │
   └───────────────────┘  │ Security-Signal bus (shared)   │        │
                          ▼                                 │        │
   ┌──── Phase 2 ─────┐                                     │        │
   │  #7 SOAR-lite     │  consumes signals + firewall       │        │
   │  #10 ZT egress    │                                    │        │
   └───────────────────┘                                    │        │
                                                            │        │
   ┌──── Phase 3 (ETW) ─────────────────────────────────────┴──┐     │
   │  #1 ETW telemetry ──► #5 DNS-tunneling ──► bandwidth acct  │     │
   └────────────────────────────────────────────────────────────┘     │
                                                                       ▼
   ┌──── Phase 4 (optional, driver dep) ───────────────────────────────────┐
   │  #6 JA3/JA4  ── matches JA3 IOCs from #8's store                       │
   └────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Cross-cutting foundation — the Security-Signal bus (build first in Phase 1)

Today, detectors push **human strings** straight to the alert panel via `push_threat_alert`
(`app.rs:987`), which appends to `alert_events: Vec<(f64, AlertTag, String)>` (`app.rs:303`) and the
`AlertPanel`. That is fine for humans but **unstructured** — you cannot correlate (#4) or trigger
playbooks (#7) off free-form text.

**Add `core/signal.rs`:**

```rust
pub struct SecuritySignal {
    pub ts:        f64,
    pub pid:       u32,
    pub process:   String,
    pub remote:    Option<String>,        // remote IP if applicable
    pub kind:      SignalKind,
    pub technique: Option<&'static str>,  // MITRE ATT&CK id, e.g. "T1059"
    pub severity:  u8,                    // 0..=100
    pub detail:    String,                // the same message shown to humans
}

pub enum SignalKind {
    IntelHit, AsnDrop, Masquerade, SpawnChain, HoneypotFlag, Beaconing,
    BaselineDeviation, ScanDetected, LateralMovement, RuleViolation,
    PolicyViolation, Tripwire, NewListenPort, DnsExfil, IocHashHit,
    MinerSignature, NewLanDevice,
}
```

**Integration (minimal, non-breaking):** add `signals: Vec<SecuritySignal>` (ring-capped ~1000) to
`ThoughtSlayerApp`, and a helper `emit_signal(&mut self, sig)` that pushes to the ring **and** calls
the existing `push_threat_alert` for the human view. Then, at each existing emit site in
`process_sniffer` (honeypot `app.rs:1070-1088`, integrity `app.rs:1169-1175`, ASN-DROP
`app.rs:1181-1192`, port-baseline `app.rs:1155`, scan/lateral/rule `app.rs:1111-1145`, foe verdict,
auto-block `app.rs:1266`), emit a typed signal alongside the alert. This is the single refactor that
unlocks Phases 1–2.

**Static ATT&CK map** (`core/signal.rs`, `const` table — no external dep):

| SignalKind | ATT&CK technique |
|---|---|
| SpawnChain (Office→shell) | T1204 User Execution → T1059 Command & Scripting |
| Masquerade | T1036 Masquerading |
| IntelHit / AsnDrop / Beaconing | T1071 App-Layer Protocol (C2) |
| BaselineDeviation / NewListenPort | T1571 Non-Standard Port |
| DnsExfil | T1048.003 Exfil / T1071.004 DNS |
| LateralMovement | T1021 Remote Services |
| ScanDetected / Tripwire | T1046 Network Service Discovery |
| MinerSignature | T1496 Resource Hijacking |
| IocHashHit | T1588 Obtain Capabilities (known-bad binary) |

---

## PHASE 0 — self-contained quick wins

### #3 — Active deception: honeyports + honeytokens *(Thinkst Canary)*

**Delivers:** decoy listening ports that nothing legitimate ever touches; any inbound connection is a
near-zero-false-positive intrusion/port-scan tripwire. Turns the *passive* honeypot **scoring**
(`honeypot.rs`) into an *active* trap.

**New module `core/deception.rs`** — `DeceptionEngine`, mirrors `Sniffer`'s thread+channel shape
(`sniffer.rs:145-194`):
- On `new(config)`, spawn a worker thread that binds `std::net::TcpListener` on each configured decoy
  port (both `0.0.0.0` and `[::]`), then loops `accept()`. On accept: capture `(peer_ip, peer_port,
  local_decoy_port, ts)`, **immediately close** (never read/write — the listener must not be
  exploitable), send a `TripwireHit` over `mpsc`. Drain in `update()` → `emit_signal(Tripwire,
  severity 90, T1046)` + optional auto-`kick_and_block` of the source.
- Decoy port defaults: 23 (telnet), 2222 (ssh-alt), 445 (smb), 3389 (rdp), 1433 (mssql), 5900 (vnc) —
  overlap intentionally with `default_honeypot_ports()` (`honeypot.rs:172`).

**Persistence:** `data/deception_config.json` (`{ enabled: bool, ports: Vec<u16>, auto_block: bool }`),
follow the `port_baseline.rs` idiom. **Default `enabled: false`** — opening listeners is a posture
change and must be user-consented (add a toggle in the UI).

**Honeytokens (v1.5 stretch):** drop canary files (`passwords.xlsx`, `wallet.dat`) in decoy dirs and
watch them with `ReadDirectoryChangesW` FFI; any open = `Tripwire` signal. Deferred because it needs a
new FFI surface; the honey**ports** are the high-value 80%.

**Edge cases / failure modes:**
- Bind fails (port already in use) → skip that port, log which, continue with the rest; never panic.
- The app will now see **its own** listening decoy sockets in the sniffer — **exclude them** from
  self-classification (filter by our own PID and the known decoy-port set in `process_sniffer`).
- Rate-limit alerts per source IP (a port scan hits all decoys in <1s → coalesce into one incident).
- IPv4 + IPv6 both bound; a firewall may block inbound — document that decoys only trip for reachable
  interfaces.
- On quit, the worker thread + listeners are reclaimed by `process::exit` (see the termination fix);
  no graceful join needed, but drop the config cleanly.

**Effort:** S (~250 LOC). **Risk:** Low. **Tests:** connect to a decoy on `127.0.0.1` in a unit test
→ assert a `TripwireHit` is produced; bind-collision handled; self-PID exclusion.

---

### #9 — LAN asset inventory + rogue-device detection *(NAC — Cisco ISE / Forescout)*

**Delivers:** passive discovery of devices on the local subnet; alert when an unknown device appears
("new device 192.168.1.57 — unrecognized"). High home value (neighbor on Wi-Fi, rogue IoT).

**New module `core/lan.rs`** — `LanMonitor`:
- Enumerate the neighbor/ARP table via **`GetIpNetTable2`** FFI (`iphlpapi.dll`) → `(ip, mac, state)`
  rows. `#[repr(C)]` `MIB_IPNET_ROW2` + `MIB_IPNET_TABLE2`, `extern "system"` — same pattern as
  `sniffer.rs` `GetExtendedTcpTable` (`sniffer.rs:87-107`). Poll every ~30–60 s (own thread, or an
  inline tick in `update()` like the 30 s autosave at `app.rs:1666`).
- MAC OUI → vendor via an **embedded** prefix table (ship a compact `data/oui_prefixes.tsv` and
  `include_str!` a curated subset, or embed like the GeoLite dbs — precedent `geo.rs:70-74`).

**Persistence:** `data/lan_devices.json` — `MAC → { first_seen, last_seen, label, trusted, vendor }`.
New MAC not in the store → `emit_signal(NewLanDevice, severity 40)` + alert; user can label/trust it.

**UI:** a new "DEVICES" panel (or a section in the existing map/graph tab). List MAC, IP, vendor,
first-seen, trust toggle.

**Edge cases / failure modes:**
- ARP/neighbor table only lists **recently-contacted** hosts — full discovery needs an active
  ping/connect sweep (raw ICMP or TCP connect probes). Note as a v1.5 enhancement; document the
  passive limitation so it doesn't read as "sees everything."
- **MAC randomization** (modern phones rotate MACs) → floods "new device" noise. Mitigate: dedupe by
  vendor+IP heuristics, let the user mute a device, and surface randomized-MAC OUIs (locally
  administered bit) distinctly.
- Filter out virtual/loopback/VPN adapters and the host's own NICs (`GetAdaptersAddresses`).
- IPv6 neighbors too (link-local `fe80::`).

**Effort:** M (~400 LOC incl. FFI + OUI table + UI). **Risk:** Low–Med (FFI struct correctness).
**Tests:** OUI lookup; new-vs-known device diffing; JSON round-trip. (The FFI table read itself is
integration-tested manually.)

---

### #8 — Offline IOC / STIX intel + binary-hash reputation *(TIP — MISP/Anomali)*

**Delivers:** match process **binaries** (SHA-256) and destinations against offline IOC bundles —
"this process's hash matches a known-malware IOC in your feed." Full-spectrum matching, still
air-gapped.

**SHA-256 — the dependency decision (recommended: zero new crate).** The project has no crypto dep and
already hand-rolls Win32 crypto FFI (`WinVerifyTrust`/`CryptQueryObject`, `process_resolver.rs:303`).
Use **BCrypt FFI** (`bcrypt.dll`: `BCryptOpenAlgorithmProvider(BCRYPT_SHA256_ALGORITHM)` →
`BCryptHashData` → `BCryptFinishHash`) in a small `utils/hash.rs` (~120 lines). Fallbacks if preferred:
the `sha2` crate (pure-Rust, small) or a hand-rolled SHA-256 (~150 lines). **Recommend BCrypt** — no
dep, matches house style.

**New module `core/ioc.rs`** — `IocStore`, modelled on `ThreatIntel` (`threat_intel.rs:36`):
```rust
pub struct IocStore {
    dir:      PathBuf,            // data/iocs/
    sha256:   HashSet<String>,   // lowercased hex
    domains:  HashSet<String>,
    asns:     HashSet<u32>,      // reuse parse_as_number idiom (threat_intel.rs:306)
    ja3:      HashSet<String>,   // consumed later by #6
    counts:   HashMap<String, usize>,
}
```
- Ingest `data/iocs/*`: STIX 2.x bundle JSON (serde_json over `objects[]`; extract simple indicator
  patterns `[file:hashes.'SHA-256' = '…']`, `[domain-name:value = '…']`, `[ipv4-addr:value = '…']`
  by **string scanning**, not a full STIX pattern engine — document the supported subset), MISP CSV,
  and plain hash/domain lists. Mirror the `EXTENSIONS`/dir-scan approach (`threat_intel.rs:19,178`).
- **Binary hashing:** at the existing hook `app.rs:1051` (`proc_path` from `resolver.resolve`), hash
  the exe (cached **permanent-by-path** exactly like `sign_cache`, `process_resolver.rs:32`). Lookup
  `ioc.sha256`. Also check `ioc.domains` against the resolved hostname (dns_cache / later ETW), and
  `ioc.asns` against `geo.asn` (mirror `asn_drop_hit`, `threat_intel.rs:104`).
- Hit → `Foe`, `is_intel_hit = true`, `emit_signal(IocHashHit, severity 95, T1588)`. Wire as a new
  post-pipeline upgrade block right beside the ASN-DROP block (`app.rs:1181-1192`).

**Ownership:** build in `App::new` beside `ThreatIntel` (`app.rs:462`); either a new field or move into
`ConnectionTracker` alongside its other `Option<Box<…>>` engines (`tracker.rs:120-126`).

**Edge cases / failure modes:**
- **Hashing cost on the hot path.** A large exe (hundreds of MB) hashed synchronously in
  `process_sniffer` would stall the UI frame. Hash on a **worker thread** (mpsc, like `dns.rs`), or
  cap file size and hash lazily; always cache. First-seen path returns "pending," result merges later.
- File locked / access denied / path empty (masquerade case, `process_resolver.rs:59`) → skip, mark
  unknown, don't false-positive.
- Malformed STIX/MISP → `unwrap_or_default`, count and skip bad records (never panic on feed data).
- Hash-collision is not a concern (SHA-256); but a **stale IOC** feed is — surface feed age like
  `oldest_file_age_days` (`threat_intel.rs:277`).

**Effort:** M (~450 LOC: BCrypt FFI + IOC store + STIX subset parse + wiring). **Risk:** Med (hot-path
hashing must be async-to-frame). **Tests:** SHA-256 known-answer vectors (empty string, "abc"); STIX
pattern extraction; IOC match; hash-cache permanence.

---

## PHASE 1 — analytics on existing data

> Build the **Security-Signal bus (§2) first** — #4 depends on it and #2 emits into it.

### #2 — UEBA composite anomaly scoring *(Exabeam / Splunk UEBA)*

**Delivers:** per-process behavioral profile beyond ports — `{ports, destination ASNs, countries,
time-of-day, connection cadence}` → a **0–100 anomaly score**. "svchost normally talks to 5 Microsoft
ASNs on weekdays; today it's beaconing to a Seychelles VPS at 3am — score 87."

**Grow `core/port_baseline.rs` into `core/behavior.rs`** (absorb, don't duplicate — two overlapping
learners would fight). `BehaviorProfile` per process:
```rust
struct BehaviorProfile {
    ports:      HashSet<u16>,          // (existing baseline)
    asns:       HashSet<u32>,          // from geo.asn via parse_as_number
    countries:  HashSet<String>,       // geo.country_code
    hour_hist:  [u32; 24],             // connections per local hour (chrono::Local)
    rate_ewma:  f64,                    // conns/hour, exponentially weighted
    obs_count:  u32,
    learned:    bool,
}
```
- `observe(process, port, &geo, now)` returns `Option<AnomalyScore>` for a **trained** process. Score =
  weighted sum of sub-signals: new port (T1571), new ASN, new country, **off-hours** (low count in the
  current `hour_hist` bucket), **rate spike** (current rate ≫ `rate_ewma`), beaconing (reuse the CoV
  math from `honeypot.rs:552-577`). Emit `BaselineDeviation`/`Beaconing` signals above a threshold.
- Time-of-day uses `chrono::Local::now()` (already used, `main.rs:78`) — allowed in-app.
- Adaptive decay so profiles track legitimate drift (mirror the honeypot `OBSERVATION_TTL` decay,
  `honeypot.rs:586`).

**Persistence:** `data/behavior_baselines.json` (richer schema). **Migration:** on load, if only the old
`port_baselines.json` exists, import its ports as a seed profile so training carries over. Loaded
profiles start `learned = true` (mirror `port_baseline.rs:110`).

**UI:** show the score as a column/badge in the connection table and a per-process drill-down (which
sub-signal fired). This is the visible payoff.

**Edge cases / failure modes:**
- **Cold start / under-training** → don't score until `obs_count > MIN_OBS` (existing gate,
  `port_baseline.rs:79`); a fresh install must not alarm on everything.
- Processes with legitimately huge fan-out (browsers, svchost) → high ASN/country cardinality is
  normal; weight *novelty rate*, not absolute count, and consider a safe-ASN discount like
  `is_safe_asn` (`honeypot.rs:579`).
- Clock changes / DST / timezone (the HOME-location work already deals with tz) → hour bucketing must
  tolerate a shifted clock without flagging everything as off-hours.
- Unbounded profile growth → cap tracked processes; evict LRU (honeypot precedent, `honeypot.rs:364`).

**Effort:** M–L (~500 LOC). **Risk:** Med (false-positive tuning is the hard part). **Tests:** off-hours
detection with fixed timestamps; new-ASN/new-country flag; rate-spike; no-alert while learning;
port_baselines.json → behavior_baselines.json migration.

---

### #4 — MITRE ATT&CK kill-chain correlation *(XDR / SIEM)*

**Delivers:** stop showing isolated alerts; **correlate them into ranked incidents** mapped to an
ATT&CK technique chain. "Office → PowerShell (T1059) → external TLS to new ASN (T1071) → new listening
port (T1571)" = **one incident**, not three toasts.

**New module `core/correlation.rs`** — `CorrelationEngine` consumes the `SecuritySignal` stream (§2):
- Group signals by **process tree** within a sliding time window (default 5 min). Process-tree keying
  reuses `resolve_spawn_chain` (`process_resolver.rs:113`, up to 6 ancestors) — signals sharing a root
  ancestor collapse into one `Incident`.
```rust
pub struct Incident {
    id:         u64,
    root_proc:  String,
    pids:       HashSet<u32>,
    remotes:    HashSet<String>,
    chain:      Vec<(f64, &'static str, String)>,  // (ts, technique, detail), ordered
    score:      u32,                                // Σ signal severities, escalated by chain length
    first_seen: f64,
    last_seen:  f64,
}
```
- Score escalates when multiple **distinct** ATT&CK tactics chain (an execution→C2→persistence
  sequence is worse than three duplicate hits). Rank incidents by score.

**UI:** a new "INCIDENTS" view (top-level tab or fold into ALERTS) — ranked list, each expandable to
its ordered technique chain and involved procs/IPs. The `alert_events` timeline (`app.rs:303`) already
gives a time-ordered feed to render against.

**Edge cases / failure modes:**
- **PID reuse** within the window → verify process identity (name + start context), don't merge
  unrelated procs that reused a PID.
- Signal storms (a scan → hundreds of signals) → cap incident chain length, dedupe repeated identical
  signals, and coalesce.
- Window expiry: an incident goes stale/closed after inactivity; don't grow unbounded.
- A benign chain (an admin legitimately running PowerShell from Explorer) must be **downweighted** —
  Explorer/console launch ≠ Office macro launch; keep the `OFFICE_SPAWNERS` distinction
  (`tracker.rs:343`).

**Effort:** M–L (~500 LOC + UI). **Risk:** Med. **Tests:** synthetic signal sequence → single incident
with correct ordered technique chain; two unrelated trees → two incidents; PID-reuse guard; window
expiry.

---

## PHASE 2 — enforcement / response (shared firewall+kill core)

### #7 — SOAR-lite response playbooks *(Palo Alto XSOAR)*

**Delivers:** user-defined IF→THEN automation. "IF a process hits an ASN-DROP IP THEN auto-block +
snapshot its process tree + kill it + toast me." With a **dry-run** mode and an **AFK-guard**
auto-contain-while-away toggle.

**New module `core/playbook.rs`** — `PlaybookEngine` consumes `SecuritySignal`s (§2):
```rust
pub struct Playbook {
    name:     String,
    enabled:  bool,
    dry_run:  bool,           // default true — log "would do X", don't execute
    trigger:  TriggerCond,    // match on SignalKind / min severity / technique / process glob
    actions:  Vec<Action>,
    throttle_secs: f64,       // suppress re-fire storms
}
pub enum Action {
    FirewallBlock, KickConnection, KillProcess, SnapshotProcessTree,
    Toast(String), LogCase, IsolateHost,   // IsolateHost = broad block-all-egress rule
}
```
- **Response primitives already exist:** `FirewallManager::block_ip` / `kick_and_block`
  (`firewall.rs:44,179`). **New FFI needed:** `KillProcess` = `OpenProcess(PROCESS_TERMINATE)` +
  `TerminateProcess` (~30 lines). `SnapshotProcessTree` reuses `resolve_spawn_chain`
  (`process_resolver.rs:113`). `LogCase` writes `data/cases/<ts>.json` (the case-file forensic export).
- **Reuse the parked hook:** `BehaviorRule.action` is already parsed-but-unused ("reserved for future
  block", `rule_engine.rs:54`) — playbook triggers can consume it.
- **AFK-guard:** idle detection via `GetLastInputInfo` FFI → when idle > N min, arm the flagged
  playbooks (flip dry_run→armed); disarm on activity.

**Persistence:** `data/playbooks.json`. Ship a **default set, all disabled + dry_run** (safe by
default).

**Edge cases / failure modes (this is the dangerous feature — treat with care):**
- **Destructive actions gated:** dry_run default; `KillProcess` requires explicit arming **and** a
  hard **protected-process allowlist** (never auto-kill signed OS-critical procs — `MUST_BE_SIGNED`
  list `tracker.rs:322` is the seed; killing lsass/csrss bluescreens the box).
- Action **throttle** to prevent a signal storm from firing 500 firewall rules.
- **Audit everything:** every executed (and every dry-run "would-have") action appends to the case
  log — the user must be able to review and undo (`unblock_ip`, `clear_all_rules` `firewall.rs:59,207`).
- Mislabeled legit process → dry-run + case-log + easy rollback is the safety net; require a
  confirmation step before first arming.

**Effort:** M–L (~500 LOC + UI editor). **Risk:** **High** (auto-response can break the user's machine —
dry-run-first is mandatory). **Tests:** trigger matching; dry-run executes nothing; throttle;
protected-process guard blocks a kill; case-log written.

---

### #10 — Zero-Trust per-app egress allowlist *(microsegmentation)*

**Delivers:** flip from default-allow to **default-deny egress per application** — each app only
reaches approved destinations; anything new is held/prompted. Host-level "Little Snitch meets
microsegmentation."

**Extend `core/process_policy.rs`** — it is this feature in embryo already (`ProcessPolicy {
allowed_cidrs, allowed_ports, action }`, `process_policy.rs:19`). Add a per-process **mode**:
```rust
enum PolicyMode { Monitor, Enforce }   // Monitor = today's alert; Enforce = deny-by-default
```
- In `Enforce` mode, **invert the current default**: empty `allowed_*` = **deny all** (today empty =
  allow-any, `process_policy.rs:89-100`). On an unapproved destination: `kick_and_block`
  (`firewall.rs:179`) + `emit_signal(PolicyViolation, T1071)` + **prompt** (UI modal: allow once /
  allow always / block). "Allow always" appends the dest to `allowed_cidrs` and persists.
- Wire the enforcement branch into the existing `policy_action` path (`app.rs:1206` already gates
  auto-block on `policy_action == "block"`).

**Persistence:** extend `data/process_policies.json` schema with `mode` (bump a schema version;
`unwrap_or_default` keeps old files working, `process_policy.rs:138`).

**Honest architectural caveat (state it in the UI):** true *inline* hold-before-connect needs a **WFP
callout driver** (kernel) — out of scope. The app does **detect-then-block** (RST via `SetTcpEntry` +
firewall rule), which is near-real-time and gets tighter once ETW (#1) lands. Document this so users
don't expect a packet-level firewall.

**Edge cases / failure modes:**
- **Don't enforce on system-critical processes** without explicit opt-in — a deny-all on svchost
  breaks Windows. Ship a protected list + a global kill-switch to instantly revert to Monitor.
- **Prompt fatigue** → start every process in a **learn/Monitor** phase (auto-builds the allowlist),
  only switch to Enforce on user command; batch prompts.
- First-connection race: the first packet may leave before the RST — acknowledge that detect-then-block
  is not a hermetic seal (that's the WFP caveat).
- Overlap with #7: share the firewall/kick primitives; a ZT violation is also a signal a playbook can
  act on.

**Effort:** M (~350 LOC + prompt UI). **Risk:** High (deny-all can break connectivity — protected list
+ kill-switch mandatory). **Tests:** Enforce empty-allowlist denies; allow-always persists; Monitor
mode unchanged; protected-process bypass.

---

## PHASE 3 — the ETW capture platform

### #1 — ETW kernel network telemetry *(EDR foundation — CrowdStrike/Defender ATP)*

**Delivers:** real-time, per-flow **byte counts**, **DNS queries**, and the **short-lived connections
the 500 ms table-poller misses entirely** (`sniffer.rs` polls `GetExtendedTcpTable` every 200–500 ms;
a connection that opens and closes between polls is invisible today — confirmed: no byte/DNS field
exists anywhere in the model).

**This is 100% local** — ETW is an in-kernel event bus; subscribing opens **no** network connection
(worth restating in the UI given the earlier user question). It's the same mechanism Defender/Sysmon
use.

**New module `core/etw.rs`** — `EtwMonitor`, **mirrors `Sniffer` exactly** (`sniffer.rs:145-194`):
`ProcessTrace` is a **blocking** pump that delivers events to a callback until the session stops — a
perfect fit for a dedicated `std::thread` forwarding parsed events over `mpsc` (no tokio needed).
```rust
pub enum EtwEvent {
    FlowBytes { key: ConnectionKey, pid: u32, tx_delta: u64, rx_delta: u64 },
    DnsQuery  { pid: u32, query: String, answers: Vec<String> },
    ShortLived{ key: ConnectionKey, pid: u32, tx: u64, rx: u64 },
}
```
- **Providers:** `Microsoft-Windows-Kernel-Network` `{7DD42A49-5329-4832-8DFD-43D979153A88}` (TCP/UDP
  send/recv events carry PID + 5-tuple + byte size) and `Microsoft-Windows-DNS-Client`
  `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}` (event 3008: query name + resolved answers).
- **Session lifecycle (raw FFI):** `StartTraceW` (`EVENT_TRACE_REAL_TIME_MODE`) → `EnableTraceEx2` per
  provider → `OpenTraceW` → `ProcessTrace` (on the worker thread) → `ControlTraceW(STOP)` to stop.
- **Two implementation paths:**
  - **(A) `ferrisetw` crate** — safe ETW session + TDH schema parsing. Fastest to a working
    prototype; validates the event schemas. Cost: pulls in `windows`-rs bindings (heavier binary).
  - **(B) Raw FFI** (`advapi32` StartTrace/EnableTraceEx2/ControlTrace + `tdh.dll` TdhGetEventInformation
    + OpenTrace/ProcessTrace) — zero new deps, matches house FFI style, but EVENT_RECORD/TDH parsing is
    ~500–800 lines of careful unsafe.
  - **Recommendation:** prototype behind a **`--features etw`** Cargo flag with (A) to prove value and
    lock the event layouts, then port hot events to (B) to drop the dep. Keep ETW **optional** so the
    core exe stays lean and matures incrementally.

**Data-model change:** add `rx_bytes: u64`, `tx_bytes: u64` to `ConnectionRecord` (`models.rs:70`).
**Correlation:** ETW events carry the 5-tuple → build a `ConnectionKey` → look up `record_map`
(`app.rs:205`) and accumulate. **Critical:** `prune_closed` rebuilds `record_map` (`app.rs:1331`), so
the ETW side must key on `ConnectionKey`, never a stored index. Merge in `update()` right after
`self.sniffer.drain()` — add `self.etw.drain()`:
- `FlowBytes` → add deltas to the record (or buffer until the poller creates it).
- `DnsQuery` → populate `dns_cache` (`app.rs:310`) with the **forward** query — strictly better than
  the current reverse-PTR worker (`dns.rs`); the PTR worker can become a fallback.
- `ShortLived` → synthesize a transient record + `conn_log` entry for a connection the poller never saw.

**Bandwidth accounting** (the "true bandwidth" payoff): the currently-dead `format_bytes`
(`net.rs:141`, only used by its own tests) finally gets a caller — per-process/per-connection MB
totals in the table + a bandwidth view. Feed byte-volume back to #2 UEBA as a new sub-signal
(volume spike).

**Edge cases / failure modes:**
- **Orphaned session after a crash:** `StartTraceW` fails `ERROR_ALREADY_EXISTS` if a prior real-time
  session with our name survived → on startup, `ControlTraceW(STOP)` the stale session by name, then
  retry. Use a fixed unique session name.
- **Event volume** on a busy host can flood the channel → **coalesce byte deltas per `ConnectionKey`
  on the ETW thread**, flush aggregated deltas every ~250–500 ms; use a bounded channel with
  drop-oldest so a burst can't OOM.
- Provider absent on older Windows → feature-detect, degrade gracefully to poll-only (the whole
  feature is behind `--features etw` anyway).
- PID reuse; IPv6 flows; UDP byte attribution (UDP has no connection — attribute per 5-tuple flow).
- TDH parsing must tolerate schema variation across Windows builds (version-check the event descriptor).
- On quit, `ControlTraceW(STOP)` → `ProcessTrace` returns → thread joins; but `process::exit`
  (termination fix) also reclaims it, so stop is best-effort.

**Effort:** **L–XL** (the platform lift — ~800–1200 LOC incl. FFI/TDH). **Risk:** High (unsafe FFI,
event-schema fidelity, volume control). **Tests:** unit-test the ETW→`ConnectionKey` correlation and
byte-accumulation logic with **synthetic** `EtwEvent`s (the live ETW pump is integration-tested
manually on an elevated desktop). `format_bytes` already has tests (`net.rs:283`).

---

### #5 — DNS tunneling / exfiltration detection *(DLP / NDR)* — rides on #1

**Delivers:** catch data smuggled over DNS (long high-entropy subdomains, abnormal query volume to one
domain) — a classic exfil channel IP blocklists never see.

**New module `core/dns_exfil.rs`** — consumes `EtwEvent::DnsQuery` (#1). Per **registrable domain**
(eTLD+1) aggregate: query count, total encoded subdomain bytes, **Shannon entropy** of subdomain
labels (hand-rolled over chars — no regex), unique-subdomain count, NXDOMAIN rate. Flag when entropy +
volume + subdomain length cross thresholds → `emit_signal(DnsExfil, severity 80, T1048.003)`.
- eTLD+1 extraction: embed a **small public-suffix subset** (or approximate via last-2-labels + a short
  multi-part-TLD table like `co.uk`) — string ops only.

**Edge cases / failure modes:**
- Legit high-volume DNS (CDNs, telemetry, Akamai-style DNS steering) → **safe-domain allowlist**
  (reuse the `safe_asn` idea, `honeypot.rs:182`); tune entropy threshold to avoid flagging base64-ish
  but benign CDN labels.
- DoH already handled upstream (`tracker.rs:203` DoH-bypass) — don't double-count.
- Short-lived campaigns → keep a rolling window; expire stale domain aggregates.

**Effort:** M (~350 LOC, gated with #1's `--features etw`). **Risk:** Med (false-positive tuning).
**Tests:** entropy calc on known strings; a synthetic tunneling burst flags; a benign CDN pattern does
not; eTLD+1 extraction.

---

## PHASE 4 — optional / heaviest (external driver dependency)

### #6 — JA3 / JA4 TLS fingerprinting *(NDR — Darktrace/ExtraHop)*

**Delivers:** fingerprint the TLS **ClientHello** to identify malware/C2 **by how it speaks, not where
it connects** — flags e.g. a default Cobalt Strike JA3 even from a process masquerading as a browser.

**Why it's Phase 4 / optional:** JA3 needs the **raw handshake bytes** (`0x16 0x03` TLS records), which
neither `GetExtendedTcpTable` nor ETW's kernel-network provider expose (ETW gives byte *counts*, not
payload). It requires **packet capture** — **npcap** or **WinDivert** — i.e. a **kernel driver install**.
That breaks the project's "single self-contained exe, admin-only" model. So:
- **Gate behind a Cargo feature `--features pcap`**, ship **disabled** by default.
- New `core/tls_fp.rs`: capture ClientHello via WinDivert (userspace, WFP-based — lighter than npcap)
  or npcap; parse the handshake fields; compute **JA3** (MD5 of the field string — reuse the BCrypt FFI
  from #8, add MD5 alg) and **JA4** (structured). Match against `IocStore.ja3` (#8 already indexes JA3).
- Hit → `Foe` + `emit_signal(IntelHit/…)`.

**Edge cases / failure modes:**
- Driver not installed / not signed → feature cleanly unavailable, clear UI message; never crash.
- TLS 1.3 encrypted ClientHello (ECH) is emerging → JA3 degrades; note the limitation and prefer JA4.
- High packet volume → capture only the handshake (first N bytes of new flows), not full payloads
  (also keeps it privacy-respecting — no payload retention).
- Correlate the captured flow back to a `ConnectionKey`/PID (the same join problem as #1).

**Effort:** **XL** (packet driver integration + TLS parse). **Risk:** **High** (external driver, breaks
single-exe model — get explicit user sign-off before starting). **Tests:** JA3 string→MD5 on a known
ClientHello vector; handshake field parse; IOC match. Capture is integration-tested manually.

**Decision required from the user before Phase 4:** does the malware-fingerprinting value justify a
kernel packet-capture driver dependency? If not, drop #6 — everything else stays a clean single exe.

---

## 3. Sequencing & milestones

- **Milestone A (Phase 0):** honeyports + LAN devices + IOC/hash. Three independent, shippable wins;
  no shared refactor; immediate visible value. *Start here.*
- **Milestone B (Phase 1):** Security-Signal bus → UEBA scoring + ATT&CK incidents. The bus is the
  keystone; build it once, both features and all of Phase 2 depend on it.
- **Milestone C (Phase 2):** SOAR playbooks + Zero-Trust egress on the shared enforcement core.
  Dry-run-first, protected-process lists mandatory.
- **Milestone D (Phase 3):** ETW platform → DNS-exfil + true bandwidth. The big lift; behind
  `--features etw`; matures incrementally (crate-prototype → hand-rolled FFI).
- **Milestone E (Phase 4, optional):** JA3/JA4 — only if the user accepts a packet-capture driver.

**Recommended first three to actually build:** **#2 UEBA** (highest payoff-to-effort, extends existing
code), **#3 honeyports** (dramatic, near-zero false positives, self-contained), **#4 ATT&CK
correlation** (turns the alert stream into real incidents). #1 ETW is the one foundational investment
that later unlocks #5 + bandwidth without breaking the no-tokio/offline constraints.

## 4. Dependency & risk register

| Concern | Decision |
|---|---|
| SHA-256 (#8) / MD5 (#6) | **Windows BCrypt FFI** (`bcrypt.dll`) — zero new crate, matches `process_resolver.rs` FFI style. Fallback: `sha2` crate or hand-rolled. |
| ETW (#1) | Prototype with **`ferrisetw`** behind `--features etw`; port hot events to raw FFI to drop the dep. `ProcessTrace` fits `std::thread`+`mpsc` — no tokio. |
| Packet capture (#6) | **npcap/WinDivert kernel driver** — the only item that breaks the single-exe model. Behind `--features pcap`, disabled default, **needs explicit user opt-in.** |
| Auto-response (#7) / deny-all (#10) | Can break the user's machine. **Dry-run default, protected-process allowlist, global kill-switch, full audit log** are mandatory, not optional. |
| False positives (#2, #5, #9) | Learn/Monitor phase before alerting; safe-ASN/safe-domain allowlists; novelty-rate not absolute-count; user mute/label. |
| New listeners (#3) / new privileges | Honeyports default **off** (opt-in); exclude own PID from self-analysis. |
| Offline guarantee | Every feature is local (ETW/ARP/hash/FFI). No feature adds a network call. IOC/STIX feeds are user-supplied files, ingested like blocklists. |

---

*All `file:line` anchors reflect the codebase as of 2026-07-09. Re-verify before editing — line numbers
drift. `cargo test` (27 tests today) is the regression gate; add the per-feature tests listed above as
each lands, and keep the build zero-warning.*
